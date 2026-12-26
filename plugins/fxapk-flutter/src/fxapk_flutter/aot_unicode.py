"""Verified compressed-pointer Dart AOT string cluster parser and static extractor.

Reads only the isolate's first canonical StringSerializationCluster across
explicitly verified Android ARM64 compressed-pointer product Dart AOT snapshot
profiles (Dart 3.2.6 through 3.12.2). Never scans the VM snapshot pool,
arbitrary rodata, unverified snapshot hashes, or Blutter text.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
import ipaddress
import re
import socket
import struct
import unicodedata
from urllib.parse import urlsplit

from fxapk.core.models import endpoint_value_matches_kind

try:
    from fxapk.core.textutil import host_is_private as _core_host_is_private
except ImportError:
    _core_host_is_private = None

from .evidence import MAX_FILE

AOT_UNICODE_GRAMMAR_VERSION = "aot-unicode/2"

_VM = b"_kDartVmSnapshotData\0"
_ISOLATE = b"_kDartIsolateSnapshotData\0"
_MAX_CLUSTER_BYTES = 16 << 20
_MAX_OBJECTS = 524_288
_MAX_STRINGS = 131_072
_MAX_UNITS = 4096
_MAX_VALIDATED_OVERSIZE_UNITS = 1_048_576
_MAX_EXTRACTED_URLS = 256
_MAX_BUSINESS_TERMS = 128

_BASIC_HAN = re.compile(r"[\u4e00-\u9fff]")
_TWO_CONTIGUOUS_HAN = re.compile(r"[\u4e00-\u9fff]{2}")

# Require RFC 3986 left-hand scheme boundary so news:// or git+https:// cannot be sliced
# into ws:// or https:// while Chinese prose, quotes, parens, and punctuation still match.
_URL_SCHEME_START_RE = re.compile(r"(?<![A-Za-z0-9+.-])(?:https?|wss?)://", re.IGNORECASE)
_URL_UNCONDITIONAL_TRAILING = ".,;:!?"
_URL_CLOSING_PAIRS = {")": "(", "]": "["}
# Unambiguous CJK prose delimiters ONLY (explicitly excluding IDNA UTS #46 dot
# equivalents U+3002 '。', U+FF0E '．', U+FF61 '｡' and fullwidth letters/digits/hyphens).
_CJK_PROSE_DELIMITERS = frozenset("，、；：！？（）【】《》「」『』“”‘’〈〉〔〕—…")
_IDNA_DOT_CHARS = frozenset(".。．｡")
_ADJACENT_URL_SEPARATORS = frozenset(",;|") | _CJK_PROSE_DELIMITERS | frozenset("。")
_ADJACENT_URL_WRAPPERS = frozenset("([{")
_ADJACENT_URL_BEFORE_WRAPPER = _ADJACENT_URL_SEPARATORS | frozenset(")]}>")
_QUOTE_BOUNDARY_AFTER = frozenset(".,;!?)]}>|") | _CJK_PROSE_DELIMITERS | frozenset("。")
_CTRL_WS_RUN_RE = re.compile(r"[\r\n\t]+")
_FORBIDDEN_AUTH_CONTROL_WS = frozenset("\x0b\x0c\x1c\x1d\x1e\x1f\x85")
_PRIVATE_HOST_EXACT = frozenset({"localhost", "localhost.localdomain", "home.arpa"})
_PRIVATE_HOST_SUFFIXES = (".localhost", ".local", ".localdomain", ".lan", ".internal", ".home.arpa")
_URL_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_PRINTF_FLAGS = frozenset("-+ #0")
_PRINTF_NON_HEX_SPECS = frozenset("siuxXoOpnrgG@")
_PRINTF_ALL_SPECS = frozenset("sdifuxXoObBcCpnaAeEgGr@")
_ASCII_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_VALID_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$")
# Only legal space chars (' ' U+0020 and ideographic space U+3000) are trimmed;
# control whitespace (\t, \r, \n, \x1f, \x85) is rejected by whole-object legality first.
_SAFE_BUSINESS_EDGE_WS = " \u3000"
_BytesLike = bytes | bytearray | memoryview

# RFC 5737 documentation/test IPv4 ranges allowed for synthetic tests; private/loopback remain blocked.
_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

_SDK_EXCLUDED_HOSTS = frozenset({
    "dart.dev",
    "api.dart.dev",
    "flutter.dev",
    "api.flutter.dev",
    "docs.flutter.dev",
    "pub.dev",
    "dartlang.org",  # leak-scan: allow public Dart SDK boilerplate exclusion host
    "w3.org",
    "www.w3.org",
    "schemas.android.com",
    "ns.adobe.com",  # leak-scan: allow public XML/XMP standard namespace exclusion host
    "xml.org",  # leak-scan: allow public XML standard namespace exclusion host
    "www.xml.org",  # leak-scan: allow public XML standard namespace exclusion host
    "unicode.org",  # leak-scan: allow public Unicode/ICU standard exclusion host
    "www.unicode.org",  # leak-scan: allow public Unicode/ICU standard exclusion host
    "iana.org",
    "www.iana.org",
    "skia.org",  # leak-scan: allow public Flutter Skia engine boilerplate exclusion host
    "chromium.org",  # leak-scan: allow public Flutter/Chromium boilerplate exclusion host
})
_SDK_GITHUB_PREFIXES = ("/flutter", "/dart-lang")

_EXTRA_LEGAL_CHARS = frozenset({"¥", "€", "·", "—", "…"})

_BOILERPLATE_EXACT = frozenset({
    # Weekdays (Simplified & Traditional)
    "星期一", "星期二", "星期三", "星期四", "星期五", "星期六", "星期日", "星期天",
    "周一", "周二", "周三", "周四", "周五", "周六", "周日", "周天",
    "週一", "週二", "週三", "週四", "週五", "週六", "週日", "週天",
    "礼拜一", "礼拜二", "礼拜三", "礼拜四", "礼拜五", "礼拜六", "礼拜日", "礼拜天",
    # Months & quarters
    "一月", "二月", "三月", "四月", "五月", "六月",
    "七月", "八月", "九月", "十月", "十一月", "十二月",
    "一月份", "二月份", "三月份", "四月份", "五月份", "六月份",
    "七月份", "八月份", "九月份", "十月份", "十一月份", "十二月份",
    "第一季度", "第二季度", "第三季度", "第四季度",
    "第一季", "第二季", "第三季", "第四季",
    # Meridiem / relative time / calendar / date picker
    "上午", "下午", "凌晨", "中午", "晚上", "傍晚",
    "今天", "昨天", "明天", "前天", "后天", "後天", "刚刚", "剛剛",
    "标准时间", "標準時間", "夏令时", "夏令時", "公元", "公元前",
    "日期范围", "日期範圍", "开始日期", "開始日期", "结束日期", "結束日期",
    # Flutter MaterialLocalizations / CupertinoLocalizations generic tooltips & actions
    "返回", "关闭", "關閉", "取消", "确定", "確定", "确认", "確認",
    "下一步", "上一步", "继续", "繼續", "完成", "保存", "儲存",
    "设置", "設定", "帮助", "幫助", "关于", "關於",
    "显示密码", "顯示密碼", "隐藏密码", "隱藏密碼",
    "复制", "複製", "粘贴", "貼上", "剪切", "剪下",
    "全选", "全選", "搜索", "搜尋", "分享", "更多",
    "删除", "刪除", "上一页", "上一頁", "下一页", "下一頁",
    "加载中", "載入中", "刷新", "重新整理",
    "跳过", "跳過", "重试", "重試", "编辑", "編輯", "清除", "折叠", "展开",
    "打开导航菜单", "顯示選單", "显示菜单", "清除文本", "选择年份",
    "选择日期", "选择时间", "输入日期", "输入时间", "上个月", "下个月",
    "第一页", "最后一页", "弹出窗口", "对话框", "抽屉式导航栏", "底部动作条",
})
_BOILERPLATE_SUBSTRINGS = (
    "标准时间",
    "標準時間",
    "夏令时",
    "夏令時",
    "夏令时间",
    "日光节约时间",
    "协调世界时",
    "協調世界時",
    "格林尼治",
    "公元",
    "GMT+",
    "GMT-",
    "UTC+",
    "UTC-",
)
_CALENDAR_RE = re.compile(
    r"^(?:星期[一二三四五六日天]|周[一二三四五六日天]|週[一二三四五六日天]|"
    r"第[一二三四1-4]季度?|"
    r"(?:十[一二]|[一二三四五六七八九十]|1[0-2]|[1-9])月份?)$"
)

# Curated >=2-Han Chinese app/business domain roots (Simplified & Traditional).
# Gating readable UTF-16LE phrases on domain roots eliminates short CSPRNG uint16 collisions
# while preserving genuine app/business phrases across real Flutter binaries.
_CN_BUSINESS_ROOTS = (
    # Account / Auth / Identity / Security
    "登录", "登入", "登錄", "注册", "註冊", "账号", "帳號", "账户", "帳戶",
    "用户", "用戶", "会员", "會員", "密码", "密碼", "验证码", "驗證碼",
    "实名", "實名", "认证", "認證", "身份", "绑定", "綁定", "安全",
    "隐私", "隱私", "协议", "協議", "权限", "權限", "授权", "授權",
    "注销", "註銷", "找回", "冻结", "凍結", "解冻", "解凍", "风控", "風控",
    # Wallet / Payment / Finance / Crypto / Transfer
    "钱包", "錢包", "支付", "充值", "提现", "提現", "余额", "餘額",
    "转账", "轉帳", "轉賬", "收款", "付款", "收银", "收銀", "银行", "銀行",
    "绑卡", "綁卡", "卡号", "卡號", "账单", "賬單", "流水", "资金", "資金",
    "金额", "金額", "入款", "出款", "入金", "出金", "代收", "代付",
    "四方", "通道", "保证金", "保證金", "手续费", "手續費", "清算", "结算", "結算",
    "汇款", "匯款", "汇率", "匯率", "币种", "幣種", "数字货币", "數字貨幣",
    "虚拟币", "虛擬幣", "交易所", "合约", "合約", "行情", "理财", "理財",
    "投资", "投資", "收益", "基金", "证券", "證券", "股票", "期货", "期貨",
    "资产", "資產", "持仓", "持倉", "买入", "買入", "卖出", "賣出",
    "矿机", "礦機", "算力", "质押", "質押", "挖矿", "挖礦", "兑换", "兌換",
    # Loan / Credit
    "借款", "贷款", "貸款", "额度", "額度", "授信", "放款", "下款",
    "还款", "還款", "分期", "借钱", "借錢", "信用", "利息", "利率",
    "提额", "提額", "秒到账", "秒到帳",
    # Order / Commerce / Merchant / Task / Commission / Bonus
    "订单", "訂單", "商城", "商店", "商户", "商戶", "商家", "店铺", "店鋪",
    "商品", "购物", "購物", "交易", "刷单", "刷單", "任务", "任務",
    "抢单", "搶單", "做单", "做單", "派单", "派單", "接单", "接單",
    "返佣", "返傭", "佣金", "傭金", "返利", "返水", "垫付", "墊付",
    "兼职", "兼職", "赚钱", "賺錢", "拉手", "分润", "分潤", "分红", "分紅",
    "提成", "奖励", "獎勵", "福利", "红包", "紅包", "活动", "活動",
    "优惠", "優惠", "积分", "積分", "抽奖", "抽獎", "签到", "簽到",
    # Gambling / Lottery / Game
    "彩票", "下注", "投注", "开奖", "開獎", "赔率", "賠率", "棋牌",
    "赌博", "賭博", "六合", "时时彩", "時時彩", "庄家", "莊家",
    "捕鱼", "捕魚", "电子", "電子", "真人", "体育", "體育", "竞猜", "競猜",
    "娱乐", "娛樂", "游戏", "遊戲", "筹码", "籌碼", "彩金", "洗码", "洗碼",
    # Support / Agent / Invite / Live / Chat / Distribution / Infra
    "客服", "在线", "在線", "人工", "联系", "聯繫", "联络", "聯絡",
    "代理", "推广", "推廣", "邀请", "邀請", "推荐", "推薦", "团队", "團隊",
    "下级", "下級", "上级", "上級", "渠道", "直播", "视频", "視頻",
    "语音", "語音", "通话", "通話", "聊天", "群聊", "私聊", "交友",
    "约会", "約會", "同城", "裸聊", "一对一", "一對一", "美颜", "美顏",
    "礼物", "禮物", "打赏", "打賞", "贵族", "貴族", "主播", "房间", "房間",
    "下载", "下載", "更新", "升级", "升級", "安装", "安裝", "版本",
    "公告", "通知", "消息", "线路", "線路", "节点", "節點", "加速",
    "域名", "官网", "官網", "备用", "備用",
    # Device / Accessibility / SMS / Spyware
    "通讯录", "通訊錄", "联系人", "聯繫人", "短信", "簡訊", "转发", "轉發",
    "拦截", "攔截", "剪贴板", "剪貼板", "无障碍", "無障礙", "辅助功能", "輔助功能",
    "远程", "遠程", "投屏", "屏幕共享", "录屏", "錄屏", "定位",
    "相册", "相冊", "通话记录", "通話記錄", "马甲", "馬甲", "上线", "上線",
)


@dataclass(frozen=True)
class _Profile:
    snapshot: bytes
    dart_version: str
    flags: tuple[bytes, ...]
    tag_mode: str  # "div2" | "div4096_64" | "div4096_128"
    num_predefined: int
    class_cid: int
    code_cid: int
    mint_cid: int
    string_cid: int
    type_cid: int
    cluster0_flags: int
    valid_flags: frozenset[int]
    immutable_phase: bool
    instance_cids: frozenset[int]
    lengths: frozenset[int]
    tables: frozenset[int]
    fixed: frozenset[int]
    non_canonical_only: frozenset[int]
    first_index: dict[tuple[int, bool], int]


def _build_profile(
    snapshot: bytes,
    dart_version: str,
    flags: tuple[bytes, ...],
    *,
    tag_mode: str,
    num_predefined: int,
    shift_after_code: int,
    typed_base: int,
    unlinked_call: int,
) -> _Profile:
    """Build an immutable cluster grammar profile from verified class_id.h constants."""
    s = shift_after_code  # 0 for Dart 3.6..3.12 (Bytecode=19), -1 for 3.2/3.5 (no Bytecode)
    typed_internal = {typed_base + 4 * k for k in range(14)}
    typed_view = (
        {typed_base + 4 * k + 1 for k in range(14)}
        | {typed_base + 4 * k + 3 for k in range(14)}
        | {typed_base + 56, typed_base + 57}
    )
    typed_ext = {typed_base + 4 * k + 2 for k in range(14)}
    class_cid = 5
    code_cid = 18
    instance_cid = 45 + s
    type_args_cid = 47 + s
    type_cid = 49 + s
    func_type_cid = 50 + s
    rec_type_cid = 51 + s
    type_param_cid = 52 + s
    closure_cid = 57 + s
    mint_cid = 61 + s
    double_cid = 62 + s
    record_cid = 67 + s
    array_cid = 90 + s
    imm_array_cid = 91 + s
    growable_cid = 92 + s
    string_cid = 93 + s
    ffi_start = string_cid + (5 if num_predefined == 176 else 3)
    ffi_cids = set(range(ffi_start, typed_base))

    lengths = frozenset(
        {
            1,          # kDeltaEncodedTypedDataCid (= kNativePointer)
            17,         # kWeakArrayCid
            23 + s,     # kObjectPoolCid
            24 + s,     # kPcDescriptorsCid
            25 + s,     # kCodeSourceMapCid
            26 + s,     # kCompressedStackMapsCid
            28 + s,     # kExceptionHandlersCid
            29 + s,     # kContextCid
            30 + s,     # kContextScopeCid
            type_args_cid,
            record_cid,
            array_cid,
            imm_array_cid,
            string_cid,
        }
        | typed_internal
    )
    tables = frozenset({type_args_cid, type_cid, func_type_cid, rec_type_cid, type_param_cid, string_cid})
    # Deliberately excludes JIT-only LanguageError/UnhandledException (42/43 in 3.6+).
    fixed = frozenset(
        {
            6, 7, 8, 9, 10, 11, 12, 13, 14, 15,  # PatchClass..KernelProgramInfo
            unlinked_call,
            36 + s, 37 + s, 38 + s, 39 + s,      # ICData, MegamorphicCache, SubtypeTestCache, LoadingUnit
            46 + s,                               # LibraryPrefix
            closure_cid,
            double_cid, 64 + s, 65 + s, 66 + s,  # Double, Float32x4, Int32x4, Float64x2
            78 + s, 80 + s, 81 + s,               # StackTrace, RegExp, WeakProperty
            86 + s, 87 + s, 88 + s, 89 + s,       # Map, ConstMap, Set, ConstSet
            growable_cid,
        }
        | typed_view
        | typed_ext
    )
    non_canonical_only = frozenset(
        {
            1, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18,
            23 + s, 24 + s, 25 + s, 26 + s, 28 + s, 29 + s, 30 + s,
            unlinked_call, 36 + s, 37 + s, 38 + s, 39 + s,
            46 + s, growable_cid,
        }
        | typed_internal
        | typed_view
        | typed_ext
    )
    first_order = (
        (string_cid, True),
        (mint_cid, True),
        (double_cid, True),
        (type_param_cid, True),
        (type_cid, True),
        (type_args_cid, True),
        (code_cid, False),
        (7, False),
        (closure_cid, True),
    )
    if tag_mode == "div2":
        cluster0_flags = 1
        valid_flags = frozenset({0, 1})
        immutable_phase = False
    elif tag_mode == "div4096_128":
        cluster0_flags = 130
        valid_flags = frozenset({0, 2, 128, 130})
        immutable_phase = True
    else:
        cluster0_flags = 66
        valid_flags = frozenset({0, 2, 64, 66})
        immutable_phase = False

    return _Profile(
        snapshot=snapshot,
        dart_version=dart_version,
        flags=flags,
        tag_mode=tag_mode,
        num_predefined=num_predefined,
        class_cid=class_cid,
        code_cid=code_cid,
        mint_cid=mint_cid,
        string_cid=string_cid,
        type_cid=type_cid,
        cluster0_flags=cluster0_flags,
        valid_flags=valid_flags,
        immutable_phase=immutable_phase,
        instance_cids=frozenset({instance_cid} | ffi_cids),
        lengths=lengths,
        tables=tables,
        fixed=fixed,
        non_canonical_only=non_canonical_only,
        first_index={pair: idx for idx, pair in enumerate(first_order)},
    )


def _flag_pair(prefix: bytes, suffix: bytes) -> tuple[bytes, bytes]:
    return (
        prefix + b"no-dwarf_stack_traces_mode " + suffix + b"\0",
        prefix + b"dwarf_stack_traces_mode " + suffix + b"\0",
    )


_FLAGS_310_STYLE = _flag_pair(
    b"product no-code_comments ",
    b"dedup_instructions no-tsan no-msan no-shared_data arm64 android compressed-pointers",
)
_FLAGS_311_STYLE = _flag_pair(
    b"product no-code_comments ",
    b"dedup_instructions no-asan no-msan no-tsan no-shared_data arm64 android compressed-pointers",
)
_FLAGS_35_STYLE = _flag_pair(
    b"product no-code_comments ",
    b"dedup_instructions no-tsan no-msan arm64 android compressed-pointers",
)
_FLAGS_32_STYLE = _flag_pair(
    b"product no-code_comments ",
    b"no-lazy_dispatchers dedup_instructions no-tsan no-asserts arm64 android compressed-pointers null-safety",
)

# Eight empirically verified Android ARM64 compressed-pointer product Dart AOT profiles.
_VERIFIED_PROFILES: dict[bytes, _Profile] = {
    p.snapshot: p
    for p in (
        _build_profile(
            b"1ce86630892e2dca9a8543fdb8ed8e22", "3.10.9", _FLAGS_310_STYLE,
            tag_mode="div4096_64", num_predefined=175, shift_after_code=0, typed_base=112, unlinked_call=35,
        ),
        _build_profile(
            b"97ff04a728735e6b6b098bdf983faaba", "3.9.2", _FLAGS_310_STYLE,
            tag_mode="div4096_64", num_predefined=175, shift_after_code=0, typed_base=112, unlinked_call=35,
        ),
        _build_profile(
            b"78da37fed6bf1489361a312568249f3f", "3.11.4", _FLAGS_311_STYLE,
            tag_mode="div4096_64", num_predefined=175, shift_after_code=0, typed_base=112, unlinked_call=35,
        ),
        _build_profile(
            b"f956f595844a2f845a55707faaaa51e4", "3.6.0", _FLAGS_35_STYLE + _FLAGS_310_STYLE,
            tag_mode="div4096_64", num_predefined=175, shift_after_code=0, typed_base=112, unlinked_call=33,
        ),
        _build_profile(
            b"41be3daaabd524b8aa7423bc24584957", "3.12.0", _FLAGS_311_STYLE,
            tag_mode="div4096_128", num_predefined=175, shift_after_code=0, typed_base=112, unlinked_call=35,
        ),
        _build_profile(
            b"ace654289f5abc240509fc941453ebc5", "3.12.2", _FLAGS_311_STYLE,
            tag_mode="div4096_128", num_predefined=175, shift_after_code=0, typed_base=112, unlinked_call=35,
        ),
        _build_profile(
            b"80a49c7111088100a233b2ae788e1f48", "3.5.3", _FLAGS_35_STYLE,
            tag_mode="div4096_64", num_predefined=174, shift_after_code=-1, typed_base=111, unlinked_call=32,
        ),
        _build_profile(
            b"f71c76320d35b65f1164dbaa6d95fe09", "3.2.6", _FLAGS_32_STYLE,
            tag_mode="div2", num_predefined=176, shift_after_code=-1, typed_base=113, unlinked_call=32,
        ),
    )
}


class _Gap(ValueError):
    """Only fixed codes escape the parser."""


def _check(condition: bool, reason: str = "invalid_layout") -> None:
    if not condition:
        raise _Gap(reason)


def _matches_at(buf: _BytesLike, needle: bytes, offset: int, limit: int) -> bool:
    end = offset + len(needle)
    return end <= limit and buf[offset:end] == needle


def _decode_slice(raw: _BytesLike, left: int, right: int, encoding: str) -> str:
    chunk = raw[left:right]
    if isinstance(chunk, memoryview):
        return chunk.tobytes().decode(encoding, errors="strict")
    return chunk.decode(encoding, errors="strict")


def _isolate(raw: _BytesLike) -> tuple[int, int, _Profile]:
    """Unique file-backed read-only isolate, no ELF name/decompression fallback."""
    _check(len(raw) <= MAX_FILE, "budget")
    _check(
        raw[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<HHI", raw, 16) == (3, 183, 1),
        "unsupported_elf",
    )
    ph, sh, _, ehsize, ps, pn, ss, sn = struct.unpack_from("<QQIHHHHH", raw, 32)
    _check((ehsize, ps, ss) == (64, 56, 64) and 0 < pn <= 64 and 0 < sn <= 128)
    _check(64 <= ph <= len(raw) - ps * pn and 64 <= sh <= len(raw) - ss * sn)
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, sh + i * ss) for i in range(sn)]
    dyn = [s for s in sections if s[1] == 11]  # SHT_DYNSYM
    _check(len(dyn) == 1, "snapshot_symbols")
    _, _, flags, _, start, size, link, _, _, entry = dyn[0]
    _check(flags == 2 and entry == 24 and size % entry == 0 and 0 < size <= 24 * 256)
    _check(start + size <= len(raw) and 0 < link < sn)
    _, kind, flags, _, names, length, *_ = sections[link]
    _check(kind == 3 and flags == 2 and length <= 65536 and names + length <= len(raw))
    loads = [struct.unpack_from("<IIQQQQQQ", raw, ph + i * ps) for i in range(pn)]
    for p in loads:
        if p[0] == 1:
            _, _, p_off, p_va, _, p_fsz, p_msz, p_al = p
            _check(
                p_fsz <= p_msz and p_off + p_fsz <= len(raw)
                and (p_al <= 1 or (p_al & (p_al - 1) == 0 and (p_va - p_off) % p_al == 0)),
                "snapshot_mapping",
            )
    found: dict[bytes, tuple[int, int, int]] = {}
    for pos in range(start, start + size, entry):
        name, info, other, index, addr, extent = struct.unpack_from("<IBBHQQ", raw, pos)
        _check(name < length)
        for key in (_VM, _ISOLATE):
            if not _matches_at(raw, key, names + name, names + length):
                continue
            _check(
                key not in found and info == 0x11 and other == 0 and 0 < index < sn,
                "snapshot_symbols",
            )
            _, kind, flags, va, off, span, *_ = sections[index]
            _check(kind == 1 and flags == 2 and off + span <= len(raw))
            _check(va <= addr and 0 < extent <= va + span - addr and addr % 64 == 0)
            base = off + addr - va
            _check(base >= 64)
            for meta_start, meta_end in (
                (ph, ph + ps * pn),
                (start, start + size),
                (names, names + length),
                (sh, sh + ss * sn),
            ):
                _check(base + extent <= meta_start or meta_end <= base)
            mappings = [
                p for p in loads
                if p[0] == 1 and p[3] < addr + extent and addr < p[3] + p[6]
            ]
            _check(len(mappings) == 1, "snapshot_mapping")
            _, mode, file, vaddr, _, backed, mem, _ = mappings[0]
            _check(
                mode == 4 and backed <= mem and file + backed <= len(raw)
                and vaddr <= addr and addr + extent <= vaddr + backed
                and file + addr - vaddr == base,
                "snapshot_mapping",
            )
            found[key] = (base, extent, index)
    _check(len(found) == 2, "snapshot_symbols")
    vm, vm_size, section = found[_VM]
    iso, iso_size, iso_section = found[_ISOLATE]
    _check(section == iso_section and vm + vm_size <= iso)
    end = 0
    matched_profile: _Profile | None = None
    matched_flags: bytes | None = None
    for base, extent in ((vm, vm_size), (iso, iso_size)):
        magic, length, kind = struct.unpack_from("<Iqq", raw, base)
        _check(magic == 0xDCDCF5F5 and kind == 3 and 52 < length + 4 <= extent)
        snap = bytes(raw[base + 20 : base + 52])
        profile = _VERIFIED_PROFILES.get(snap)
        _check(profile is not None, "unsupported_snapshot")
        assert profile is not None
        flags_match = next(
            (
                cand for cand in profile.flags
                if 52 + len(cand) < length + 4 and _matches_at(raw, cand, base + 52, base + length + 4)
            ),
            None,
        )
        _check(flags_match is not None, "unsupported_snapshot")
        assert flags_match is not None
        if matched_profile is None:
            matched_profile = profile
            matched_flags = flags_match
        else:
            _check(
                profile is matched_profile and flags_match == matched_flags,
                "unsupported_snapshot",
            )
        end = base + length + 4
        # The aligned RO image is separate from the cluster stream.
        image = base + ((length + 4 + 63) & ~63)
        _check(image + 64 <= base + extent and not any(raw[end:image]))
        declared, = struct.unpack_from("<Q", raw, image)
        _check(image + declared == base + extent and not any(raw[image + 8 : image + 64]))
        _check(declared % 16 == 0 and (base != iso or declared > 64))
    assert matched_profile is not None and matched_flags is not None
    return iso + 52 + len(matched_flags), end, matched_profile


class _Stream:
    def __init__(self, raw: _BytesLike, offset: int, end: int) -> None:
        self.raw, self.pos, self.end = raw, offset, end

    def number(self, *, signed: bool = False, bits: int = 32) -> int:
        # Dart datastream.h terminates with bit 7 SET, unlike ordinary LEB128.
        value = 0
        previous = 0
        for shift in range(0, bits, 7):
            _check(self.pos < self.end)
            b = self.raw[self.pos]
            self.pos += 1
            if b >= 128:
                digit = b - (192 if signed else 128)
                if shift:
                    _check(not (digit == 0 and (not signed or not previous & 64)))
                    _check(not (signed and digit == -1 and previous & 64))
                value |= digit << shift
                if signed:
                    _check(-(1 << (bits - 1)) <= value < 1 << (bits - 1))
                else:
                    _check(value < 1 << bits)
                return value
            previous = b
            value |= b << shift
        raise _Gap("invalid_layout")

    def table(self, count: int, *, allow_excluded: bool = False) -> None:
        # Canonical set: two metadata slots, then a power-of-two bucket array.
        buckets, first = self.number() - 2, self.number()
        _check(0 < buckets <= 4 * _MAX_OBJECTS and not buckets & (buckets - 1))
        _check(first <= count and (allow_excluded or first == 0))
        occupied = 0
        for _ in range(first, count):
            occupied += 1 + self.number()
            _check(occupied <= buckets)


def _alloc(s: _Stream, profile: _Profile) -> tuple[int, list[int]]:
    base, total, clusters, instructions, data_offset = (s.number() for _ in range(5))
    _check(0 < base < total <= _MAX_OBJECTS and 0 < clusters <= 4096, "budget")
    _check(0 < instructions <= total and data_offset == 64, "unsupported_cluster")
    start = s.pos
    remaining = total - base
    previous = -1
    seen_flags: set[tuple[int, int]] = set()
    seen_canon: set[tuple[int, bool]] = set()
    strings: list[int] = []
    for i in range(clusters):
        if profile.tag_mode == "div2":
            tag = s.number(signed=True, bits=64)
            cid, flags = divmod(tag, 2)
            canonical = flags == 1
        else:
            tag = s.number(signed=True)
            cid, flags = divmod(tag, 4096)
            canonical = bool(flags & 2)
        _check(0 < cid < 1 << 19 and flags in profile.valid_flags)
        if i == 0:
            _check(cid == profile.string_cid and flags == profile.cluster0_flags, "unsupported_cluster")
        if cid < profile.num_predefined and cid in profile.non_canonical_only:
            _check(flags == 0, "unsupported_cluster")
        _check((cid, flags) not in seen_flags)
        seen_flags.add((cid, flags))
        if not profile.immutable_phase:
            _check((cid, canonical) not in seen_canon)
        seen_canon.add((cid, canonical))

        first_idx = profile.first_index.get((cid, canonical))
        if first_idx is not None:
            order = first_idx
        elif canonical:
            order = len(profile.first_index) + cid
        elif profile.immutable_phase and (flags & 128):
            order = len(profile.first_index) + (1 << 19) + cid
        else:
            order = len(profile.first_index) + (2 << 19) + cid
        _check(order > previous and (i != 0 or order == 0), "unsupported_cluster")
        previous = order

        count = s.number()
        _check(0 < count <= remaining)
        if cid == profile.class_cid:
            _check(count <= profile.num_predefined)
            cids = {s.number(signed=True) for _ in range(count)}
            _check(len(cids) == count and min(cids) > 0 and max(cids) < profile.num_predefined)
            count += s.number()
        elif cid == profile.code_cid:
            _check(count == instructions)
            for _ in range(count):
                s.number(signed=True)
            _check(s.number() == 0, "unsupported_cluster")
        elif cid == profile.mint_cid:
            for _ in range(count):
                s.number(signed=True, bits=64)
        elif cid in profile.lengths:
            if i == 0:
                _check(count <= _MAX_STRINGS, "budget")
                strings = [s.number() for _ in range(count)]
            else:
                for _ in range(count):
                    s.number()
        elif cid >= profile.num_predefined or cid in profile.instance_cids:
            next_field = s.number(signed=True)
            instance_size = s.number(signed=True)
            _check(0 <= next_field <= instance_size and instance_size > 0)
        elif cid not in profile.fixed and cid not in profile.tables:
            raise _Gap("unsupported_cluster")
        if cid in profile.tables and canonical:
            s.table(count, allow_excluded=(cid == profile.type_cid))
        remaining -= count
        _check(remaining >= 0)
    _check(
        remaining == 0
        and {(profile.class_cid, False), (profile.code_cid, False), (7, False)} <= seen_canon
    )
    return start, strings


def _spans(s: _Stream, strings: list[int]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for encoded in strings:
        _check(s.number() == encoded, "string_length_mismatch")
        units, wide = divmod(encoded, 2)
        end = s.pos + (1 + wide) * units
        _check(end < s.end)
        if wide:
            _check(0 < units <= _MAX_UNITS, "budget")
            spans.append((s.pos, end))
        s.pos = end
    return spans


def _validate_utf16le_chunked(raw: _BytesLike, left: int, right: int) -> None:
    """Strictly validate UTF-16LE in bounded chunks without breaking split surrogate pairs."""
    chunk_bytes = _MAX_UNITS * 2
    pos = left
    while pos < right:
        stop = min(pos + chunk_bytes, right)
        if stop < right:
            last_unit = raw[stop - 2] | (raw[stop - 1] << 8)
            if 0xD800 <= last_unit <= 0xDBFF:
                stop -= 2
                if stop == pos:
                    stop = pos + 2
        _decode_slice(raw, pos, stop, "utf-16-le")
        pos = stop


def _fill_string_spans(
    s: _Stream, strings: list[int]
) -> tuple[list[tuple[int, int, int, bool]], int, int]:
    """Validate every duplicate fill length and collect bounded OneByte/TwoByte spans."""
    entries: list[tuple[int, int, int, bool]] = []
    oversized = 0
    empty_onebyte = 0
    for string_idx, encoded in enumerate(strings):
        _check(s.number() == encoded, "string_length_mismatch")
        units, wide = divmod(encoded, 2)
        end = s.pos + (1 + wide) * units
        _check(end < s.end)
        if wide and units == 0:
            raise _Gap("invalid_length")
        if units > _MAX_UNITS:
            # Flutter 3.9+ embeds wide SDK lookup tables > 4096 units; enforce a hard
            # cap and strictly validate UTF-16LE surrogates in bounded chunks so unpaired
            # surrogates in oversized strings still fail closed.
            _check(units <= _MAX_VALIDATED_OVERSIZE_UNITS, "budget")
            if wide:
                _validate_utf16le_chunked(s.raw, s.pos, end)
            oversized += 1
        elif units == 0:
            empty_onebyte += 1
        else:
            entries.append((string_idx, s.pos, end, bool(wide)))
        s.pos = end
    return entries, oversized, empty_onebyte


def _is_rfc5737_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _RFC5737_NETS)


def _is_excluded_sdk_url(host: str, path: str) -> bool:
    for sdk_host in _SDK_EXCLUDED_HOSTS:
        if host == sdk_host or host.endswith("." + sdk_host):
            return True
    if host == "github.com":
        low_path = path.lower()
        for prefix in _SDK_GITHUB_PREFIXES:
            if low_path == prefix or low_path.startswith(prefix + "/"):
                return True
    return False


def _is_private_domain_host(trimmed: str) -> bool:
    if _core_host_is_private is not None and _core_host_is_private(trimmed):
        return True
    return trimmed in _PRIVATE_HOST_EXACT or trimmed.endswith(_PRIVATE_HOST_SUFFIXES)


def _is_noncanonical_numeric_ipv4(host: str, labels: list[str]) -> bool:
    """Reject legacy inet_aton / hex / octal / short-form numeric IPv4 host representations."""
    if labels and _NUMERIC_IPV4_LABEL_RE.match(labels[-1]):
        return True
    if len(labels) <= 4 and all(_NUMERIC_IPV4_LABEL_RE.match(label) for label in labels):
        return True
    try:
        socket.inet_aton(host)
    except OSError:
        return False
    return True


def _matched_closing_indices(url: str, opening: str, closing: str) -> set[int]:
    """Return indices of closing delimiters paired with an earlier unmatched opener."""
    depth = 0
    matched: set[int] = set()
    for idx, ch in enumerate(url):
        if ch == opening:
            depth += 1
        elif ch == closing and depth > 0:
            depth -= 1
            matched.add(idx)
    return matched


def _strip_unmatched_trailing_punct(url: str) -> str:
    """Trim trailing prose punctuation while preserving order-matched closing ')' / ']'."""
    end = len(url)
    matched_cache: dict[str, set[int]] = {}
    while end > 0:
        pos = end - 1
        tail = url[pos]
        if tail in _URL_UNCONDITIONAL_TRAILING:
            end -= 1
            continue
        opening = _URL_CLOSING_PAIRS.get(tail)
        if opening is not None:
            matched = matched_cache.get(tail)
            if matched is None:
                matched = _matched_closing_indices(url, opening, tail)
                matched_cache[tail] = matched
            if pos not in matched:
                end -= 1
                continue
        break
    return url if end == len(url) else url[:end]


def _is_fullwidth_host_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        0xFF10 <= cp <= 0xFF19
        or 0xFF21 <= cp <= 0xFF3A
        or 0xFF41 <= cp <= 0xFF5A
        or cp == 0xFF0D
    )


def _has_ambiguous_authority_boundary(
    text: str,
    start: int,
    end: int,
    *,
    enclosing_quote: str | None = None,
    escaped_quote: bool = False,
    closed_by_quote: bool = False,
    split_at_adjacent: bool = False,
    scan_limit: int | None = None,
    next_scheme_start: int | None = None,
) -> bool:
    """Reject bare-authority tokens followed by ambiguous delimiters or split continuations."""
    if split_at_adjacent:
        return False
    if closed_by_quote:
        after_idx = end + (2 if escaped_quote else 1)
        if after_idx >= len(text):
            return False
        after_ch = text[after_idx]
        if after_ch.isspace() or after_ch in _QUOTE_BOUNDARY_AFTER or after_ch == ":":
            return False
        return True

    limit = len(text) if scan_limit is None else min(len(text), scan_limit)
    if end >= limit:
        return False
    token = text[start:end]
    sep = token.find("://")
    if sep <= 0:
        return True
    rest = token[sep + 3 :]
    # If the matched token already reached '/', '?', or '#', the authority ended cleanly.
    if any(delim in rest for delim in ("/", "?", "#")):
        return False

    next_ch = text[end]

    # Inspect the ENTIRE consecutive CR/LF/TAB run directly on text (no 512-char truncation
    # before skipping whitespace), matching WHATWG / Python urlsplit behavior.
    ctrl_match = _CTRL_WS_RUN_RE.match(text, end, limit)
    if ctrl_match is not None:
        after_pos = ctrl_match.end()
        if after_pos >= limit:
            return False
        if _URL_SCHEME_START_RE.match(text, after_pos, limit) is not None:
            return False
        # Collapse any further CR/LF/TAB up to the next hard delimiter (' ', '/', '?', '#',
        # '|', or active enclosing quote). Fail closed if >512 non-control chars appear without
        # a hard delimiter. Do NOT stop at unquoted quotes so "\t'user@actual.test/path" and
        # "\tus\"er@actual.test/path" are inspected completely.
        collapsed_chars: list[str] = []
        stop_ch = ""
        p = after_pos
        while p < limit:
            ch = text[p]
            if ch in ("\r", "\n", "\t"):
                p += 1
                continue
            if ch in (" ", "/", "?", "#", "|") or (
                enclosing_quote is not None and ch == enclosing_quote
            ):
                stop_ch = ch
                break
            if len(collapsed_chars) >= 512:
                return True
            collapsed_chars.append(ch)
            p += 1
        collapsed = "".join(collapsed_chars)
        if "@" in collapsed:
            return True
        first = text[after_pos]
        if first in _IDNA_DOT_CHARS or _is_fullwidth_host_char(first):
            return True
        if any(dot in collapsed for dot in _IDNA_DOT_CHARS):
            return True
        if collapsed and stop_ch in ("/", "?", "#"):
            return True
        if first.isascii() and (first.isalnum() or first in ".-:/?#_~%+'!$&=*,;"):
            # Allow unrelated prose lines like "Email: support@example.test" only when
            # there is no tab in the separator, no '@' in collapsed, and the token is a
            # non-port prose word ending in ':' followed by space.
            if (
                "\t" not in ctrl_match.group(0)
                and collapsed.endswith(":")
                and collapsed[:-1].isalpha()
                and after_pos + len(collapsed) < limit
                and text[after_pos + len(collapsed)] == " "
            ):
                return False
            return True
        return False

    if next_ch in _FORBIDDEN_AUTH_CONTROL_WS:
        return True

    # Bound non-control authority continuation checks at the next independent URL scheme
    # so Chinese prose like "https://a.test，备用https://b.test/y" stays unambiguous while
    # glued bare-authority continuations fold CR/LF/TAB just like Python urlsplit.
    effective_limit = (
        min(limit, next_scheme_start)
        if next_scheme_start is not None and next_scheme_start >= end
        else limit
    )
    zpos = end
    if next_ch == " ":
        while zpos < effective_limit and text[zpos] == " ":
            zpos += 1
        z_checked = 0
        while zpos < effective_limit:
            zch = text[zpos]
            if zch in ("/", "?", "#", "\r", "\n"):
                break
            if zch == "@":
                return True
            z_checked += 1
            if z_checked >= 512:
                return True
            zpos += 1
    else:
        z_checked = 0
        while zpos < effective_limit:
            zch = text[zpos]
            if zch in ("\r", "\n", "\t"):
                zpos += 1
                continue
            if zch in (" ", "|") or (enclosing_quote is not None and zch == enclosing_quote):
                break
            if zch in ("@", "/", "?", "#"):
                return True
            z_checked += 1
            if z_checked >= 512:
                return True
            zpos += 1

    if next_ch in ('"', "'"):
        after_quote = text[end + 1] if end + 1 < limit else ""
        if not after_quote or after_quote.isspace() or after_quote in _QUOTE_BOUNDARY_AFTER:
            return False
        if after_quote == ":" and enclosing_quote == next_ch:
            return False
        return True
    if next_ch == "\\":
        return True
    return False


def _has_url_format_placeholder(url: str) -> bool:
    """Linear O(N) case-consistent check for template placeholders and printf directives.

    Valid RFC 3986 percent-encoded bytes (%[0-9A-Fa-f]{2} with byte value >= 0x20, e.g.
    %20a, %20f, %20login, %E4%B8%AD) take precedence over printf placeholder detection,
    matching fxapk-hermes worker semantics while keeping %0d/%0D and %0b/%0B case-consistent.
    """
    if "${" in url or any(ch in url for ch in "{}<>"):
        return True
    n = len(url)
    i = 0
    while i < n:
        pos = url.find("%", i)
        if pos == -1:
            return False
        if pos + 2 >= n:
            return True
        c1, c2 = url[pos + 1], url[pos + 2]
        # Non-hex specifier right after '%' cannot be a valid %XX escape (%s, %s1, %i, %u, %x, ...).
        if c1 in _PRINTF_NON_HEX_SPECS:
            return True
        # Every valid percent-encoding MUST start with two case-insensitive hex digits (%XX).
        # This rejects %d/, %1$s, %.2f, %-5d, %+d, %ld, %zu, and malformed % escapes uniformly.
        if c1 not in _HEX_CHARS or c2 not in _HEX_CHARS:
            return True
        byte_val = int(url[pos + 1 : pos + 3], 16)
        # Valid RFC 3986 percent-encoded bytes (>= 0x20) take strict precedence BEFORE printf
        # checks, regardless of whether the following char is a letter ('a'..'f'), delimiter, or EOF.
        if byte_val >= 0x20:
            i = pos + 3
            continue
        # For control-byte hex prefixes (< 0x20, e.g. %02d, %08x, %08xauth, %10s, %10p, %10g,
        # %10c, %10.2f, %12$s), reject multi-char printf directives while preserving case-consistent
        # 2-hex escapes (%0d == %0D, %0b == %0B).
        j = pos + 1
        k = j
        while k < n and url[k].isdigit():
            k += 1
        if k > j and k < n and url[k] == "$":
            j = k + 1
        while j < n and url[j] in _PRINTF_FLAGS:
            j += 1
        while j < n and url[j].isdigit():
            j += 1
        if j < n and url[j] == ".":
            j += 1
            while j < n and url[j].isdigit():
                j += 1
        if j + 1 < n and url[j : j + 2] in ("hh", "ll"):
            j += 2
        elif j < n and url[j] in "hlztj":
            j += 1
        if j >= pos + 3 and j < n and url[j] in _PRINTF_ALL_SPECS:
            return True
        i = pos + 3
    return False


def _trim_validated_authority_and_prose(
    raw_token: str,
    *,
    preserve_literal: bool = False,
) -> str | None:
    """Validate full URL authority before trimming trailing CJK/ASCII prose delimiters."""
    # Reject control/format/surrogate/PUA chars anywhere in the token up front.
    if any(
        ch.isspace() or unicodedata.category(ch) in _URL_FORBIDDEN_UNICODE_CATEGORIES
        for ch in raw_token
    ):
        return None
    sep = raw_token.find("://")
    if sep <= 0:
        return None
    scheme_prefix = raw_token[: sep + 3]
    rest = raw_token[sep + 3 :]
    # Locate end of raw authority (first '/', '?', or '#').
    auth_end = len(rest)
    for delim in ("/", "?", "#"):
        idx = rest.find(delim)
        if idx != -1 and idx < auth_end:
            auth_end = idx
    raw_authority = rest[:auth_end]
    raw_tail = rest[auth_end:]

    # Any '@' in the full authority means embedded userinfo -> reject the whole token
    # so text before Han/controls cannot be fabricated into a destination host.
    if not raw_authority or "@" in raw_authority:
        return None

    if raw_tail:
        # With an explicit path/query/fragment, authority MUST be clean ASCII.
        if not raw_authority.isascii():
            return None
        # Only trim trailing CJK prose starting at an unambiguous prose delimiter
        # (e.g. "https://cdn.example.invalid/cfg/app.json，请勿泄露").
        cut = len(raw_tail)
        for idx, ch in enumerate(raw_tail):
            if ch in _CJK_PROSE_DELIMITERS:
                cut = idx
                break
            if ch == "。" and (
                idx + 1 == len(raw_tail)
                or "\u4e00" <= raw_tail[idx + 1] <= "\u9fff"
                or raw_tail[idx + 1] in _CJK_PROSE_DELIMITERS
            ):
                cut = idx
                break
            if not ch.isascii():
                return None
        candidate = scheme_prefix + raw_authority + raw_tail[:cut]
    else:
        # No path/query/fragment: reject IDNA dot equivalents ('。'/'．'/'｡'),
        # fullwidth host chars, and Han jammed onto authority; trim only at an
        # unambiguous non-IDNA CJK prose delimiter with no '@' after it.
        cut = len(raw_authority)
        for idx, ch in enumerate(raw_authority):
            if ch in _CJK_PROSE_DELIMITERS:
                if "@" in raw_authority[idx:]:
                    return None
                cut = idx
                break
            if not ch.isascii():
                return None
        candidate = scheme_prefix + raw_authority[:cut]

    if preserve_literal:
        return candidate
    return _strip_unmatched_trailing_punct(candidate)


def _validate_url_candidate(
    raw_candidate: str,
    *,
    preserve_literal: bool = False,
) -> str | None:
    candidate = _trim_validated_authority_and_prose(
        raw_candidate,
        preserve_literal=preserve_literal,
    )
    if candidate is None or not 10 <= len(candidate) <= 512:
        return None
    if _has_url_format_placeholder(candidate):
        return None
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https", "ws", "wss"}:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    try:
        _ = parsed.port
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None

    # IP host validation: unwrap IPv4-mapped IPv6 and explicitly reject multicast
    # plus any non-global address (loopback, RFC 1918 private, RFC 6598 CGNAT,
    # link-local, unspecified, reserved), allowing RFC 5737 TEST-NET for synthetic tests.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if not endpoint_value_matches_kind(host, "ip"):
            return None
        check_ip = (
            ip.ipv4_mapped
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
            else ip
        )
        if check_ip.is_multicast:
            return None
        if not _is_rfc5737_ip(check_ip) and (
            not check_ip.is_global
            or check_ip.is_private
            or check_ip.is_loopback
            or check_ip.is_link_local
            or check_ip.is_unspecified
            or check_ip.is_reserved
        ):
            return None
        return candidate

    # Domain host validation
    if not endpoint_value_matches_kind(host, "domain"):
        return None
    trimmed = host[:-1] if host.endswith(".") else host
    if "." not in trimmed:
        return None
    if _is_private_domain_host(trimmed):
        return None
    labels = trimmed.split(".")
    if any(not _ASCII_DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    if _is_noncanonical_numeric_ipv4(trimmed, labels):
        return None
    tld = labels[-1]
    if not _VALID_TLD_RE.match(tld):
        return None
    if _is_excluded_sdk_url(trimmed, parsed.path):
        return None
    return candidate


def _find_closing_quote(text: str, start_from: int, quote: str, *, escaped: bool) -> int:
    """Find matching closing quote in one linear scan, preserving parenthesized apostrophes."""
    n = len(text)
    pos = start_from
    paren_depth = 0
    fallback = -1
    while pos < n:
        ch = text[pos]
        if ch.isspace():
            break
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        if escaped:
            if ch == "\\" and pos + 1 < n and text[pos + 1] == quote:
                if paren_depth == 0:
                    return pos
                after_idx = pos + 2
                if (
                    after_idx >= n
                    or text[after_idx].isspace()
                    or text[after_idx] in _QUOTE_BOUNDARY_AFTER
                    or text[after_idx] == ":"
                ):
                    fallback = pos
                pos += 2
                continue
        elif ch == quote:
            if quote != "'" or paren_depth == 0:
                return pos
            after_idx = pos + 1
            if after_idx >= n or text[after_idx].isspace() or text[after_idx] in _QUOTE_BOUNDARY_AFTER:
                fallback = pos
        pos += 1
    return fallback


def _iter_urls_from_text(text: str) -> Iterator[tuple[int, str]]:
    """Linear O(N) URL scanner propagating quote context and splitting adjacent URLs."""
    matches = list(_URL_SCHEME_START_RE.finditer(text))
    if not matches:
        return
    n = len(text)
    num_matches = len(matches)
    cursor = 0
    mi = 0
    active_quote: str | None = None
    active_escaped = False
    active_quote_end = -1

    while mi < num_matches:
        match = matches[mi]
        start = match.start()
        if start < cursor:
            mi += 1
            continue
        scheme_end = match.end()

        enclosing_quote: str | None = None
        escaped_quote = False
        quote_end = -1
        if active_quote is not None and start < active_quote_end:
            enclosing_quote = active_quote
            escaped_quote = active_escaped
            quote_end = active_quote_end
        else:
            if start >= 2 and text[start - 2] == "\\" and text[start - 1] in ('"', "'"):
                enclosing_quote = text[start - 1]
                escaped_quote = True
            elif start >= 1 and text[start - 1] in ('"', "'"):
                enclosing_quote = text[start - 1]
            if enclosing_quote is not None:
                quote_end = _find_closing_quote(text, scheme_end, enclosing_quote, escaped=escaped_quote)
                if quote_end != -1:
                    active_quote = enclosing_quote
                    active_escaped = escaped_quote
                    active_quote_end = quote_end
                else:
                    active_quote = None
                    active_quote_end = -1

        hard_limit = quote_end if quote_end != -1 else n
        pos = scheme_end
        auth_ended = False
        in_query = False
        next_mi = mi + 1
        split_at_adjacent = False

        while pos < hard_limit:
            if next_mi < num_matches and pos == matches[next_mi].start():
                prev_idx = pos - 1
                if prev_idx >= scheme_end:
                    prev_ch = text[prev_idx]
                    if prev_ch in _CJK_PROSE_DELIMITERS or prev_ch == "。":
                        split_at_adjacent = True
                        break
                    if not in_query and prev_ch in (",", ";"):
                        split_at_adjacent = True
                        break
                    if (
                        not in_query
                        and prev_ch in _ADJACENT_URL_WRAPPERS
                        and prev_idx > scheme_end
                        and text[prev_idx - 1] in _ADJACENT_URL_BEFORE_WRAPPER
                    ):
                        pos = prev_idx
                        split_at_adjacent = True
                        break
                next_mi += 1
            ch = text[pos]
            if ch in ("/", "?", "#"):
                auth_ended = True
                if ch == "?":
                    in_query = True
            elif ch.isspace():
                break
            elif ch in _CJK_PROSE_DELIMITERS:
                if next_mi < num_matches and matches[next_mi].start() == pos + 1:
                    split_at_adjacent = True
                break
            elif not ch.isascii():
                if auth_ended and ch == "。":
                    if next_mi < num_matches and matches[next_mi].start() == pos + 1:
                        split_at_adjacent = True
                        break
                    if (
                        pos + 1 >= hard_limit
                        or text[pos + 1].isspace()
                        or "\u4e00" <= text[pos + 1] <= "\u9fff"
                        or text[pos + 1] in _CJK_PROSE_DELIMITERS
                    ):
                        break
                    # Followed by ASCII or another non-Han/non-delimiter char (e.g.
                    # "https://a.test/x。foo/bar"): include the next char so raw_tail does
                    # not end at '。' and trigger end-of-token trimming.
                    pos += 2
                    break
                # Non-ASCII non-delimiter characters invalidate both authority and tail in
                # _trim_validated_authority_and_prose; include this char and break in O(1).
                pos += 1
                break
            elif ch == "|":
                if next_mi < num_matches and matches[next_mi].start() == pos + 1:
                    split_at_adjacent = True
                break
            elif enclosing_quote is None and ch in ('"', "\\"):
                break
            pos += 1

        raw_end = pos
        closed_by_quote = quote_end != -1 and raw_end == quote_end
        preserve_literal = (not split_at_adjacent) and (
            (start == 0 and raw_end == n) or closed_by_quote
        )
        token = text[start:raw_end]
        next_scheme_start = matches[next_mi].start() if next_mi < num_matches else None
        validated: str | None = None
        if not _has_ambiguous_authority_boundary(
            text,
            start,
            raw_end,
            enclosing_quote=enclosing_quote,
            escaped_quote=escaped_quote,
            closed_by_quote=closed_by_quote,
            split_at_adjacent=split_at_adjacent,
            scan_limit=quote_end if quote_end != -1 else None,
            next_scheme_start=next_scheme_start,
        ):
            validated = _validate_url_candidate(token, preserve_literal=preserve_literal)
            if validated is not None:
                yield start, validated

        if closed_by_quote:
            cursor = raw_end + (2 if escaped_quote else 1)
        elif validated is not None and len(validated) < len(token):
            cursor = start + len(validated)
        else:
            cursor = raw_end
        mi += 1
        while mi < num_matches and matches[mi].start() < cursor:
            mi += 1


def _extract_urls_from_text(
    text: str,
    out: list[str],
    seen: set[str],
    *,
    records: list[dict[str, object]] | None = None,
    string_index: int = 0,
    elf_offset: int = 0,
    byte_length: int = 0,
    encoding: str = "latin1",
) -> None:
    if "://" not in text:
        return
    for char_offset, validated in _iter_urls_from_text(text):
        if validated in seen:
            continue
        seen.add(validated)
        if len(out) < _MAX_EXTRACTED_URLS:
            out.append(validated)
            if records is not None:
                records.append({
                    "url": validated,
                    "string_index": string_index,
                    "elf_offset": elf_offset,
                    "byte_length": byte_length,
                    "encoding": encoding,
                    "char_offset": char_offset,
                })


def _is_legal_business_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x4E00 <= cp <= 0x9FFF
        or 0x20 <= cp <= 0x7E
        or 0x3000 <= cp <= 0x303F
        or 0xFF01 <= cp <= 0xFF5E
        or 0x2010 <= cp <= 0x2027
        or 0x2030 <= cp <= 0x203A
        or ch in _EXTRA_LEGAL_CHARS
    )


@lru_cache(maxsize=8192)
def _han_encoding_flags(ch: str) -> tuple[bool, bool, bool, bool]:
    """Return (in_gb2312, gb2312_level1, in_big5, big5_level1)."""
    try:
        gb = ch.encode("gb2312")
    except UnicodeEncodeError:
        gb = b""
    try:
        b5 = ch.encode("big5")
    except UnicodeEncodeError:
        b5 = b""
    in_gb = len(gb) == 2
    gb_l1 = in_gb and 0xB0 <= gb[0] <= 0xD7
    in_b5 = len(b5) == 2
    b5_l1 = in_b5 and 0xA4 <= b5[0] <= 0xC6
    return in_gb, gb_l1, in_b5, b5_l1


def _is_valid_chinese_business_term(raw_text: str) -> str | None:
    """Validate whole-object legality on the original string before trimming spaces."""
    if not raw_text or len(raw_text) > 128:
        return None
    if not all(_is_legal_business_char(ch) for ch in raw_text):
        return None
    text = raw_text.strip(_SAFE_BUSINESS_EDGE_WS)
    if not 2 <= len(text) <= 48:
        return None
    if "://" in text:
        return None
    if _TWO_CONTIGUOUS_HAN.search(text) is None:
        return None
    han = [ch for ch in text if "\u4e00" <= ch <= "\u9fff"]
    total = len(han)
    if total < 2:
        return None
    if total >= 3 and len(set(han)) == 1:
        return None

    gb_ok = b5_ok = True
    gb_l1 = b5_l1 = 0
    for ch in han:
        in_gb, is_gb1, in_b5, is_b51 = _han_encoding_flags(ch)
        if not in_gb:
            gb_ok = False
        elif is_gb1:
            gb_l1 += 1
        if not in_b5:
            b5_ok = False
        elif is_b51:
            b5_l1 += 1
        if not (gb_ok or b5_ok):
            return None

    min_l1 = total if total == 2 else (total * 85 + 99) // 100
    if not ((gb_ok and gb_l1 >= min_l1) or (b5_ok and b5_l1 >= min_l1)):
        return None

    if text in _BOILERPLATE_EXACT or _CALENDAR_RE.match(text):
        return None
    if any(sub in text for sub in _BOILERPLATE_SUBSTRINGS):
        return None
    if not any(root in text for root in _CN_BUSINESS_ROOTS):
        return None
    return text


def unicode_coverage(raw: _BytesLike) -> dict[str, str | int]:
    """No text, hashes, inferred uses or partial counts on rejected layouts."""
    try:
        start, end, profile = _isolate(raw)
        _check(end - start <= _MAX_CLUSTER_BYTES, "budget")
        s = _Stream(raw, start, end)
        alloc, strings = _alloc(s, profile)
        fill = s.pos
        spans = _spans(s, strings)  # validate *all* duplicate lengths before decoding
        han = 0
        for left, right in spans:
            value = _decode_slice(raw, left, right, "utf-16-le")
            han += _BASIC_HAN.search(value) is not None
        return {
            "status": "partial",
            "reason": "canonical_isolate_only",
            "alloc_offset": alloc,
            "fill_offset": fill,
            "fill_end": s.pos,
            "canonical_strings": len(strings),
            "utf16le_objects": len(spans),
            "basic_han_objects": han,
        }
    except _Gap as gap:
        return {"status": "unavailable", "reason": str(gap)}
    except UnicodeDecodeError:
        return {"status": "unavailable", "reason": "invalid_utf16le"}
    except struct.error:
        return {"status": "unavailable", "reason": "invalid_layout"}


def extract_aot_static_candidates(raw: _BytesLike) -> dict[str, object]:
    """Fail-closed extraction of static URLs and readable Chinese phrases from Dart AOT strings."""
    try:
        start, end, profile = _isolate(raw)
        _check(end - start <= _MAX_CLUSTER_BYTES, "budget")
        s = _Stream(raw, start, end)
        _, strings = _alloc(s, profile)
        entries, oversized, empty_onebyte = _fill_string_spans(s, strings)
        urls: list[str] = []
        url_records: list[dict[str, object]] = []
        seen_urls: set[str] = set()
        terms: list[str] = []
        seen_terms: set[str] = set()
        onebyte_count = empty_onebyte
        wide_count = 0
        han_count = 0
        for string_idx, left, right, is_wide in entries:
            if is_wide:
                wide_count += 1
                text = _decode_slice(raw, left, right, "utf-16-le")
                if _BASIC_HAN.search(text) is not None:
                    han_count += 1
                    phrase = _is_valid_chinese_business_term(text)
                    if phrase is not None and phrase not in seen_terms:
                        seen_terms.add(phrase)
                        if len(terms) < _MAX_BUSINESS_TERMS:
                            terms.append(phrase)
                _extract_urls_from_text(
                    text,
                    urls,
                    seen_urls,
                    records=url_records,
                    string_index=string_idx,
                    elf_offset=left,
                    byte_length=right - left,
                    encoding="utf16le",
                )
            else:
                onebyte_count += 1
                text = _decode_slice(raw, left, right, "latin-1")
                _extract_urls_from_text(
                    text,
                    urls,
                    seen_urls,
                    records=url_records,
                    string_index=string_idx,
                    elf_offset=left,
                    byte_length=right - left,
                    encoding="latin1",
                )
        url_total_matched = len(seen_urls)
        business_term_total_matched = len(seen_terms)
        return {
            "available": True,
            "status": "partial",
            "reason": "canonical_isolate_only",
            "snapshot": profile.snapshot.decode("ascii"),
            "dart_version_hint": profile.dart_version,
            "canonical_strings": len(strings),
            "onebyte_strings": onebyte_count,
            "utf16le_objects": wide_count,
            "basic_han_objects": han_count,
            "oversized_strings_skipped": oversized,
            "urls": urls,
            "url_records": url_records,
            "url_total_matched": url_total_matched,
            "url_budget_truncated": url_total_matched > _MAX_EXTRACTED_URLS,
            "business_terms": terms,
            "business_term_total_matched": business_term_total_matched,
            "business_term_budget_truncated": business_term_total_matched > _MAX_BUSINESS_TERMS,
        }
    except _Gap as gap:
        return {
            "available": False,
            "status": "unavailable",
            "reason": str(gap),
            "urls": [],
            "url_records": [],
            "business_terms": [],
        }
    except UnicodeDecodeError:
        return {
            "available": False,
            "status": "unavailable",
            "reason": "invalid_utf16le",
            "urls": [],
            "url_records": [],
            "business_terms": [],
        }
    except struct.error:
        return {
            "available": False,
            "status": "unavailable",
            "reason": "invalid_layout",
            "urls": [],
            "url_records": [],
            "business_terms": [],
        }


_IOS_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{12,4096}")
_IOS_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00|[\x00-\xff][\x4e-\x9f\x30\xff]){2,2048}")


def _ios_unavailable(reason: str) -> dict[str, object]:
    return {
        "available": False,
        "status": "unavailable",
        "reason": reason,
        "urls": [],
        "url_records": [],
        "business_terms": [],
    }


def extract_ios_macho_aot_candidates(raw: _BytesLike) -> dict[str, object]:
    """Docker-free bounded heuristic URL & Chinese business-term scan over iOS ARM64 App.framework.

    Reuses :mod:`fxapk.core.macho_static` to select the ARM64 slice (preserving the slice's
    member-relative base offset for Fat Mach-Os) and resolve ``_kDartVmSnapshotData`` /
    ``_kDartIsolateSnapshotData`` across both ``LC_SYMTAB`` and the export trie.
    """
    if len(raw) > MAX_FILE:
        return _ios_unavailable("budget")
    from fxapk.core.macho_static import find_macho_symbol_offsets, parse_macho

    parsed = parse_macho(raw, extract_strings=False)
    if not parsed.ok or parsed.selected_arch not in {"arm64", "arm64e"} or parsed.slice_size < 32:
        return _ios_unavailable("unsupported_macho")
    slice_mv, syms = find_macho_symbol_offsets(
        raw, frozenset({"_kDartVmSnapshotData", "_kDartIsolateSnapshotData"})
    )
    vm_off = syms.get("_kDartVmSnapshotData")
    iso_off = syms.get("_kDartIsolateSnapshotData")
    if vm_off is None or iso_off is None:
        return _ios_unavailable("snapshot_symbols")
    if vm_off == iso_off or vm_off + 56 > len(slice_mv) or iso_off + 56 > len(slice_mv):
        return _ios_unavailable("invalid_layout")
    vm_magic, vm_len, vm_kind = struct.unpack_from("<Iqq", slice_mv, vm_off)
    iso_magic, iso_len, iso_kind = struct.unpack_from("<Iqq", slice_mv, iso_off)
    if vm_magic != 0xDCDCF5F5 or iso_magic != 0xDCDCF5F5 or vm_kind != 3 or iso_kind != 3:
        return _ios_unavailable("invalid_layout")
    if (
        vm_len <= 48
        or iso_len <= 48
        or vm_off + 4 + vm_len > len(slice_mv)
        or iso_off + 4 + iso_len > len(slice_mv)
    ):
        return _ios_unavailable("invalid_layout")
    vm_snap = bytes(slice_mv[vm_off + 20 : vm_off + 52])
    iso_snap = bytes(slice_mv[iso_off + 20 : iso_off + 52])
    if vm_snap != iso_snap or not all(c in b"0123456789abcdef" for c in iso_snap):
        return _ios_unavailable("invalid_layout")
    vm_end = vm_off + 4 + vm_len
    iso_end = iso_off + 4 + iso_len
    for clo, chi in parsed.crypt_ranges:
        if chi > clo and ((vm_off < chi and clo < vm_end) or (iso_off < chi and clo < iso_end)):
            return _ios_unavailable("encrypted_macho_payload")
    return _heuristic_isolate_scan(
        slice_mv, iso_off, iso_len, iso_snap, parsed.slice_offset,
        platform="ios", reason="ios_isolate_heuristic_scan",
    )


def _heuristic_isolate_scan(
    slice_mv: _BytesLike, iso_off: int, iso_len: int, iso_snap: bytes, slice_offset: int,
    *, platform: str, reason: str,
) -> dict[str, object]:
    """Bounded printable-run scan of an already-validated isolate snapshot (no object-graph parsing)."""
    iso_span = min(iso_len + 4, _MAX_CLUSTER_BYTES)
    budget_clipped = (iso_len + 4) > _MAX_CLUSTER_BYTES
    scan_truncated = budget_clipped
    region = bytes(slice_mv[iso_off + 52 : iso_off + iso_span])
    nul_flags = region.find(b"\x00", 0, 1024)
    flags_bytes = region[:nul_flags] if nul_flags > 0 else b""
    body_start = (nul_flags + 1) if nul_flags > 0 else 0
    body = region[body_start:]
    base_off = slice_offset + iso_off + 52 + body_start

    profile = _VERIFIED_PROFILES.get(iso_snap)
    dart_hint = profile.dart_version if profile is not None else "unknown"
    urls: list[str] = []
    url_records: list[dict[str, object]] = []
    seen_urls: set[str] = set()
    terms: list[str] = []
    seen_terms: set[str] = set()
    ascii_runs = 0
    wide_runs = 0
    onebyte_count = 0
    han_count = 0
    str_idx = 0

    n_body = len(body)
    a_pos = 0
    while a_pos + 12 <= n_body:
        m = _IOS_ASCII_RUN_RE.search(body, a_pos)
        if m is None:
            break
        if ascii_runs >= _MAX_STRINGS:
            scan_truncated = True
            break
        ascii_runs += 1
        ms, me = m.start(), m.end()
        if budget_clipped and me == n_body:
            # Discard run touching the artificial _MAX_CLUSTER_BYTES boundary so clipped prefixes are never emitted.
            break
        if me - ms == 4096 and me < n_body and 0x20 <= body[me] <= 0x7E:
            # Skip entire overlong printable run so we never emit a split/truncated URL prefix.
            while me < n_body and 0x20 <= body[me] <= 0x7E:
                me += 1
            scan_truncated = True
            a_pos = me
            continue
        a_pos = me
        raw_run = m.group()
        if b"://" not in raw_run:
            continue
        onebyte_count += 1
        text = raw_run.decode("ascii", errors="strict")
        url_text = text
        if me < n_body and body[me] >= 0x7F:
            last_ws = max(text.rfind(" "), text.rfind("\t"))
            url_text = text[:last_ws] if last_ws >= 0 else ""
        if "://" in url_text:
            _extract_urls_from_text(
                url_text, urls, seen_urls, records=url_records,
                string_index=str_idx, elf_offset=base_off + ms,
                byte_length=len(raw_run), encoding="latin1",
            )
        str_idx += 1

    # Two parity-locked passes over body so even- and odd-aligned UTF-16LE strings never shadow each other.
    max_steps = _MAX_STRINGS * 4
    for parity in (0, 1):
        pos = parity
        steps = 0
        while pos + 4 <= n_body:
            if wide_runs >= _MAX_STRINGS or steps >= max_steps:
                scan_truncated = True
                break
            steps += 1
            m = _IOS_UTF16LE_RUN_RE.search(body, pos)
            if m is None:
                break
            ms, me = m.start(), m.end()
            if (ms & 1) != parity:
                pos = ms + 1
                continue
            if budget_clipped and me >= n_body - 1:
                # Discard UTF-16LE run touching the artificial _MAX_CLUSTER_BYTES boundary (including split trailing code unit).
                break
            if me - ms == 4096 and me + 2 <= n_body:
                cont = _IOS_UTF16LE_RUN_RE.match(body, me - 2)
                if cont is not None and cont.end() > me:
                    while cont is not None and cont.end() > me:
                        me = cont.end()
                        cont = _IOS_UTF16LE_RUN_RE.match(body, me - 2) if me + 2 <= n_body else None
                    scan_truncated = True
                    pos = me
                    continue
            raw_run = m.group()
            pos = me
            wide_runs += 1
            text = raw_run.decode("utf-16-le", errors="strict")
            if _BASIC_HAN.search(text) is not None:
                han_count += 1
                phrase = _is_valid_chinese_business_term(text)
                if phrase is not None and phrase not in seen_terms:
                    seen_terms.add(phrase)
                    if len(terms) < _MAX_BUSINESS_TERMS:
                        terms.append(phrase)
            if "://" in text:
                url_text = text
                if me + 2 <= n_body and int.from_bytes(body[me : me + 2], "little") > 0x20:
                    last_ws = max(text.rfind(" "), text.rfind("\t"))
                    url_text = text[:last_ws] if last_ws >= 0 else ""
                if "://" in url_text:
                    _extract_urls_from_text(
                        url_text, urls, seen_urls, records=url_records,
                        string_index=str_idx, elf_offset=base_off + ms,
                        byte_length=len(raw_run), encoding="utf16le",
                    )
            str_idx += 1

    return {
        "available": True,
        "status": "partial",
        "reason": reason,
        "platform": platform,
        "snapshot": iso_snap.decode("ascii"),
        "snapshot_flags": flags_bytes.decode("ascii", errors="ignore"),
        "dart_version_hint": dart_hint,
        "canonical_strings": 0,
        "heuristic_runs": ascii_runs + wide_runs,
        "scan_truncated": scan_truncated,
        "onebyte_strings": onebyte_count,
        "utf16le_objects": wide_runs,
        "basic_han_objects": han_count,
        "oversized_strings_skipped": 0,
        "urls": urls,
        "url_records": url_records,
        "url_total_matched": len(seen_urls),
        "url_budget_truncated": len(seen_urls) > _MAX_EXTRACTED_URLS,
        "business_terms": terms,
        "business_term_total_matched": len(seen_terms),
        "business_term_budget_truncated": len(seen_terms) > _MAX_BUSINESS_TERMS,
    }


#: Windows desktop Flutter ships the Dart AOT snapshot as ELF ``data/app.so`` (x86-64, or AArch64 on Windows on Arm).
_WINDOWS_ELF_MACHINES = frozenset({62, 183})


def _elf_dynsym_offsets(raw: _BytesLike, names: frozenset[bytes]) -> dict[bytes, tuple[int, int]] | None:
    """File offsets of exported ELF64 LE dynamic symbols, resolved through their section; None on any layout doubt."""
    if len(raw) < 64 or raw[:6] != b"\x7fELF\x02\x01":
        return None
    e_type, machine = struct.unpack_from("<HH", raw, 16)
    if e_type != 3 or machine not in _WINDOWS_ELF_MACHINES:
        return None
    sh, = struct.unpack_from("<Q", raw, 40)
    ss, sn = struct.unpack_from("<HH", raw, 58)
    if ss != 64 or not 0 < sn <= 128 or not 64 <= sh <= len(raw) - ss * sn:
        return None
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, sh + i * ss) for i in range(sn)]
    dyn = [sec for sec in sections if sec[1] == 11]
    if len(dyn) != 1:
        return None
    _, _, _, _, start, size, link, _, _, entry = dyn[0]
    if entry != 24 or size % 24 or not 0 < size <= 24 * 4096 or start + size > len(raw) or not 0 < link < sn:
        return None
    _, kind, _, _, str_off, str_len, *_ = sections[link]
    if kind != 3 or not 0 < str_len <= 1 << 20 or str_off + str_len > len(raw):
        return None
    strtab = bytes(raw[str_off:str_off + str_len])
    found: dict[bytes, tuple[int, int]] = {}
    for pos in range(start, start + size, 24):
        name, info, _other, index, addr, extent = struct.unpack_from("<IBBHQQ", raw, pos)
        if name >= str_len:
            return None
        end = strtab.find(b"\0", name)
        label = strtab[name:end if end >= 0 else str_len]
        if label not in names:
            continue
        if label in found or info & 0xF != 1 or not 0 < index < sn:
            return None
        _, sec_kind, _, va, off, span, *_ = sections[index]
        if sec_kind != 1 or extent <= 0 or not va <= addr or addr + extent > va + span or off + span > len(raw):
            return None
        found[label] = (off + addr - va, extent)
    return found if len(found) == len(names) else None


def extract_windows_elf_aot_candidates(raw: _BytesLike) -> dict[str, object]:
    """Bounded heuristic URL / Chinese business-term scan over a Windows Flutter ``data/app.so``.

    The canonical cluster parser is profile-locked to verified Android ARM64 builds, so Windows
    snapshots get the same printable-run heuristic as iOS: ``status=partial``, ``heuristic_static``.
    """
    if len(raw) > MAX_FILE:
        return _ios_unavailable("budget")
    syms = _elf_dynsym_offsets(raw, frozenset({b"_kDartVmSnapshotData", b"_kDartIsolateSnapshotData"}))
    if syms is None:
        return _ios_unavailable("snapshot_symbols")
    (vm_off, vm_extent), (iso_off, iso_extent) = syms[b"_kDartVmSnapshotData"], syms[b"_kDartIsolateSnapshotData"]
    if vm_off == iso_off or vm_off + 56 > len(raw) or iso_off + 56 > len(raw):
        return _ios_unavailable("invalid_layout")
    vm_magic, vm_len, vm_kind = struct.unpack_from("<Iqq", raw, vm_off)
    iso_magic, iso_len, iso_kind = struct.unpack_from("<Iqq", raw, iso_off)
    if vm_magic != 0xDCDCF5F5 or iso_magic != 0xDCDCF5F5 or vm_kind != 3 or iso_kind != 3:
        return _ios_unavailable("invalid_layout")
    # 快照必须整段落在各自符号声明的范围内：扫描不得越出所属符号。
    if vm_len <= 48 or iso_len <= 48 or vm_len + 4 > vm_extent or iso_len + 4 > iso_extent:
        return _ios_unavailable("invalid_layout")
    vm_snap, iso_snap = bytes(raw[vm_off + 20:vm_off + 52]), bytes(raw[iso_off + 20:iso_off + 52])
    if vm_snap != iso_snap or not all(c in b"0123456789abcdef" for c in iso_snap):
        return _ios_unavailable("invalid_layout")
    return _heuristic_isolate_scan(
        raw, iso_off, iso_len, iso_snap, 0, platform="windows", reason="windows_isolate_heuristic_scan",
    )
