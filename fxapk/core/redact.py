"""高敏值脱敏（隐私安全）。

fxapk 会提取个人隐私数据 / 钱包私钥助记词 / 后端凭据 / 运行时登录态等**高敏值**。

``digest`` **默认脱敏**（`fxapk digest <报告>` 不带参数即已脱敏）；要明文原值须显式
`--no-redact`。明文始终在本地完整 report.json 里，不受这个开关影响。脱敏后消费方仍看得到
「存在哪类高敏线索 + 后续去向」，只是拿不到原值。

★**保护范围仅限 digest**——别以为「装了脱敏」就等于整个工具的输出都安全了：

- 受本开关保护：``fxapk digest``；
- **不受保护、原样输出**：``fxapk jsonl`` / ``fxapk diff`` / ``fxapk lead show|restore|replay`` /
  ``fxapk corpus events|ls|seen|shared-config|shared-native|shared-build-env|link-candidates`` /
  ``fxapk corpus link-discover|link-explain|link-groups --evidence-values raw`` /
  ``fxapk probe-leads`` /
  ``fxapk pcap-leads``（都明确面向 agent 消费，各自在运行时打一行提醒；权威名单以
  :data:`UNREDACTED_AGENT_COMMANDS` 为准，corpus 那几条经台账的 ``key_iocs`` 带出线索原值，
  而那份台账不按类别过滤高敏）、``fxapk export`` 的 CSV、HTML / PDF 报告、``letters`` 文书、
  ``corpus add`` 的存证、``case close`` 的回写、以及 ``report.json`` 本身。这些多半就该是
  本地证据载体，但把它们贴给第三方服务时**没有任何东西替你挡着**。

★脱敏是**尽力而为**，不是完整的 DLP。确切的保证只有两条：

  1. 高敏类别（见 :data:`SENSITIVE_CATEGORIES`）的 ``value`` 按类别 mask；
  2. **lead 自身**的若干自由文本字段（见 ``report.digest._compact_lead``），以及 digest 投影段里
     这些文本：``findings`` 的标题、``visibility`` 的 notes / next_actions、``closure`` 的
     gaps / next_actions / source_summary / checks、``overseas_targets`` 与 ``control_chains``，
     先经 :func:`scrub_urls` 处理 URL，再经 :func:`scrub_pii` 抹掉邮箱 / 国内手机号 / 身份证号 /
     长数字串这几类**有固定形态**的东西。例外：``control_chains`` 的 ``source_url`` 先整体经
     :func:`redact_url` 去掉 userinfo、查询串、片段与路径段 ``;`` 矩阵参数，再做除 URL 外的同一套清洗；
     非高敏类别线索的 URL ``value``（含协议相对 URL）与 ``CONFIG_KEY`` 的键名、非机密取值，含
     ``?``/``#``/``@``/``;`` 的 URL 先经 :func:`redact_url`，再做除 URL 外的同一套清洗；``id``、``status``、
     ``check_id``、各类哈希等标识 / 枚举键（``report.digest._SCRUB_SKIP_KEYS``）的取值若只含
     字母数字与少量符号且不含 Telegram bot token 与 OTP 键值（如 ``otp:<4–8 位数字>``），则原样保留；
     取值中含国内手机号（可带 86 / 0086 / +86 前缀，前后不接数字）、或前后不接数字的 18 位证件号
     与 16–19 位卡号形态数字段时仍遮蔽，但整串是合法哈希（无前缀或 md5/sha1/sha256/sha384/sha512
     前缀加对应长度的十六进制）时即使含这类数字也原样保留。``remote_config_artifacts`` 不进入 digest，
     只留在本地报告。

  这两条之外不保证脱敏（digest 另会遮蔽 OTP 键值（含各类别线索 ``value``）、宿主机用户目录路径等少数固定形态；OTP 只认
  ``_OTP_KEY_NAMES`` 与以「验证码」结尾的键名后接 4–8 位数字的字面形态，其他键名及 Unicode 转义、
  百分号编码、Base64、全角数字等编码形态不保证；来源名、主张名、checks/findings 的 id 等固定词表原样）。姓名、
  地址、护照号、境外号码这类没有稳定形态的东西任何位置都抹不掉，**别把它当成「输出已净化」**。
"""

from __future__ import annotations

import hashlib
import os
import traceback
from collections.abc import Callable
import re
from urllib.parse import SplitResult, urlsplit, urlunsplit
import sys

#: 会把线索原值打到 stdout、且**不做任何脱敏**的命令。它们不受 ``digest`` 那个开关保护——
#: 只写 docstring 挡不住任何人，故各自在运行时真打一行。
#:
#: ★**这份名单是人工维护的，必然滞后**。复审里连着三轮各补出一批（先是 jsonl，再是 diff 与
#:   corpus events，再是 corpus ls/seen 与三条 lead 子命令）——每次都是「以为列全了」。
#:   新增命令时**别指望有人记得回来加**：判断方法是问一句「它的 stdout 里会不会出现
#:   ``Lead.value`` 或台账的 ``key_iocs``」，会就加进来。
#:   真正的出路是反过来做——让输出线索的命令默认走脱敏、显式声明才给明文，那是另一刀。
UNREDACTED_AGENT_COMMANDS: frozenset[str] = frozenset(
    {
        # 直接输出报告里的 Lead.value
        "jsonl", "diff", "lead show", "lead restore", "lead replay",
        # 输出 corpus 里的 lead
        "corpus events",
        # 经台账的 key_iocs 带出线索原值（那份台账不按类别过滤高敏）
        "corpus ls", "corpus seen", "corpus shared-config", "corpus shared-native",
        "corpus shared-build-env", "corpus link-candidates",
        # 标签引导发现默认 omit 安全；只有显式 raw 会带出家族标识和技术锚原值
        "corpus link-discover --evidence-values raw",
        "corpus link-explain --evidence-values raw",
        "corpus link-groups --evidence-values raw",
        # 无 -o 时把新生成的线索台账直接打到 stdout
        "probe-leads", "pcap-leads",
    }
)


def warn_unredacted_agent_output(command: str, *, safe_alternative: str | None = None) -> None:
    """往 **stderr** 打一行「本命令不脱敏」的警告。

    ★必须走 stderr：这些命令的 stdout 是给机器解析的数据流（JSONL / JSON），掺一行非数据进去
      会把下游的 ``| jq`` 打坏。走 stderr 则管道里干干净净，而人在终端上照样看得见。
    """
    alternative = (
        f"可改用 `{safe_alternative}` 输出不含原始标识符的聚合结果。"
        if safe_alternative
        else "本命令暂无等价安全导出，原始输出不要直接交给第三方服务。"
    )
    print(
        f"⚠ {command} 不做脱敏：输出里**若含**高敏值（钱包私钥/助记词、后端凭据、个人隐私数据），"
        "会原样带出。`fxapk digest` 只处理报告摘要，不能替代本命令的输出；"
        + alternative,
        file=sys.stderr,
    )


#: 高敏类别：其 value 在 agent 摘要里默认脱敏（明文只留本地完整报告）。
#: ★ 须与 models.LeadCategory 的高敏类目**同步维护**：新增「可直接控资金 / 登录 / 含受害人 PII /
#: 可解全部流量」的类别时务必加进来，否则会绕过 digest 脱敏。
SENSITIVE_CATEGORIES = frozenset(
    {
        "WALLET_SECRET",  # 钱包私钥 / 助记词
        "BACKEND_CREDENTIAL",  # 后端 / 管理凭据
        "RUNTIME_CREDENTIAL",  # 运行时登录态 / 凭据
        "VICTIM_DATA",  # 受害人物证（PII）
        "CRYPTO_RECIPE",  # 应用层加密配方（含 key/iv，凭此可解全部加密流量）
        "REMOTE_CONTROL",  # 无障碍远控劫持的被害人银行/支付 app（含被害人关联；动态侧已标高敏，须同步脱敏）
    }
)


def mask(value: str) -> str:
    """中间脱敏：保留首尾少量字符与长度信息，不泄露明文。"""
    s = str(value or "")
    if not s:
        return s
    if len(s) <= 8:
        return "***（已脱敏）"
    return f"{s[:3]}***{s[-2:]}（已脱敏，{len(s)} 字符）"


_WEBRTC_TURN_CRED_RE = re.compile(r"^(webrtc_turn:[^=\s]+)=(.+)$", re.IGNORECASE | re.DOTALL)


def redact_turn_credential(value: object) -> str | None:
    """将 ``webrtc_turn:<host>=<username>:<credential>`` 脱敏为 ``webrtc_turn:<host>=[REDACTED]``。"""
    if not isinstance(value, str):
        return None
    m = _WEBRTC_TURN_CRED_RE.match(value.strip())
    if m is None:
        return None
    return f"{m.group(1)}=[REDACTED]"


def is_redacted_turn_credential_value(value: object) -> bool:
    """判断 BACKEND_CREDENTIAL 线索值是否为已脱敏的 ``webrtc_turn:<host>=[REDACTED]`` 标记。"""
    if not isinstance(value, str):
        return False
    m = _WEBRTC_TURN_CRED_RE.match(value.strip())
    return m is not None and m.group(2).strip() == "[REDACTED]"


def redact_value(category: object, value: object) -> object:
    """高敏类别的 value → 脱敏；其余原样返回。

    非字符串高敏 value（如携带 key/iv 的 dict/list、数字）先 str() 再脱敏——否则会绕过
    脱敏把明文带进可能经云端模型处理的 agent 上下文。value 为 None 时原样放行（非敏感物证）。
    """
    cat = str(category or "").strip().upper()
    if cat in SENSITIVE_CATEGORIES and value is not None:
        if cat == "BACKEND_CREDENTIAL":
            turn_masked = redact_turn_credential(value)
            if turn_masked is not None:
                return turn_masked
        return mask(value if isinstance(value, str) else str(value))
    return value


#: 结构化 PII 模式（用于自由文本兜底脱敏）：邮箱 / 中国手机号 / 18 位身份证 / 银行卡等长数字串。
#: ★顺序有意：先邮箱，再身份证(18)，再手机(11)，最后泛长数字(13-19)——避免长数字规则先吞掉身份证/卡号的语义。
_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+"),  # email (anchored against ReDoS)
    re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),        # 18 位身份证
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),         # 中国大陆手机号
    re.compile(r"(?<!\d)\d{13,19}(?!\d)"),           # 银行卡 / 其它长数字串
)
_PII_MASK = "***（PII已脱敏）"


def scrub_pii(text: object) -> tuple[str, bool]:
    """从**自由文本**里抹除结构化 PII（邮箱/手机号/身份证/银行卡长数字），返回 ``(脱敏后文本, 是否命中)``。

    用于 digest --redact 对 subject/notes/where_to_request/evidence_to_obtain 等自由文本兜底——
    这些字段不经 value 的类别脱敏，动态侧一旦把受害人手机号/证件号写进去，会绕过脱敏带进云端 agent。
    ★局限（如实标注）：只抹**结构化**模式；姓名、地址等非模式化 PII 无法可靠正则识别，须靠上游不写入明文。
    """
    s = str(text or "")
    if not s:
        return s, False
    hit = False
    for idx, pat in enumerate(_PII_PATTERNS):
        if idx == 0 and "@" not in s:
            continue
        s, n = pat.subn(_PII_MASK, s)
        if n:
            hit = True
    return s, hit


_URL_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:https?|wss?|ftps?|sftp|mqtts?|xmpp|stomp|amqps?|tcp|ssl|tls|rediss?)://"
)
_URL_STOP_CHARS = frozenset('<>"`')

_URL_HASH_LENGTH = 12
_REDACTED_URL = "<redacted-url>"
_REDACTED_QUERY = "***"
_REDACTED_FRAGMENT = "***"
_MATRIX_PARAM_RE = re.compile(r";[^/]*")


def _url_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[
        :_URL_HASH_LENGTH
    ]


def _safe_netloc(parts: SplitResult) -> str:
    """Build a netloc without URL userinfo."""
    hostname = parts.hostname
    if not hostname:
        return ""

    # urlsplit().hostname removes IPv6 brackets.
    host = f"[{hostname}]" if ":" in hostname else hostname

    try:
        port = parts.port
    except ValueError:
        # An invalid port makes the URL unsafe to reproduce in logs.
        return ""

    return f"{host}:{port}" if port is not None else host


def redact_url(value: object, *, include_fingerprint: bool = True) -> str:
    """Return a stable URL representation safe for logs and error artifacts.

    The representation removes userinfo and replaces query, fragment and
    path-segment ``;matrix`` parameter contents. It never returns the original
    value when parsing fails.
    """
    raw = value if isinstance(value, str) else str(value)
    fingerprint = _url_fingerprint(raw)

    try:
        parts = urlsplit(raw)
        netloc = _safe_netloc(parts)

        if not parts.scheme or not netloc:
            rendered = _REDACTED_URL
        else:
            rendered = urlunsplit(
                (
                    parts.scheme.lower(),
                    netloc,
                    _MATRIX_PARAM_RE.sub(";" + _REDACTED_QUERY, parts.path),
                    _REDACTED_QUERY if parts.query else "",
                    _REDACTED_FRAGMENT if parts.fragment else "",
                )
            )
            if _URL_SCHEME_RE.search(rendered, len(parts.scheme) + 3) is not None:
                rendered = _REDACTED_URL
    except (TypeError, ValueError, UnicodeError):
        rendered = _REDACTED_URL

    if include_fingerprint:
        return f"{rendered} [url:{fingerprint}]"
    return rendered


def scrub_urls(text: object) -> tuple[str, bool]:
    """Redact absolute URLs embedded in free text using linear bracket-balanced scanning."""
    raw = text if isinstance(text, str) else str(text)
    n = len(raw)
    out: list[str] = []
    cursor = 0
    changed = False
    while cursor < n:
        match = _URL_SCHEME_RE.search(raw, cursor)
        if match is None:
            out.append(raw[cursor:])
            break
        start = match.start()
        pos = match.end()
        open_apos = start > 0 and raw[start - 1] == "'"
        depth_p = depth_b = depth_c = 0
        matched_closes: set[int] = set()

        def _adjacent_scheme(idx: int) -> bool:
            j = idx + 1
            if j < n and raw[j] in ",;:":
                j += 1
            if j < n and raw[j] in "([{":
                j += 1
            return j < n and _URL_SCHEME_RE.match(raw, j) is not None

        while pos < n:
            ch = raw[pos]
            if ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _URL_STOP_CHARS:
                break
            if ch == "'":
                if open_apos and (
                    pos + 1 >= n or raw[pos + 1].isspace() or raw[pos + 1] in ',.;:)]}>"`'
                ):
                    break
                pos += 1
                continue
            if ch == "(":
                depth_p += 1
            elif ch == ")":
                if depth_p > 0:
                    depth_p -= 1
                    matched_closes.add(pos)
                elif _adjacent_scheme(pos):
                    break
            elif ch == "[":
                depth_b += 1
            elif ch == "]":
                if depth_b > 0:
                    depth_b -= 1
                    matched_closes.add(pos)
                elif _adjacent_scheme(pos):
                    break
            elif ch == "{":
                depth_c += 1
            elif ch == "}":
                if depth_c > 0:
                    depth_c -= 1
                    matched_closes.add(pos)
                elif _adjacent_scheme(pos):
                    break
            pos += 1
        while pos > match.end():
            last = raw[pos - 1]
            if last in ")]}" and (pos - 1) not in matched_closes:
                pos -= 1
            elif (
                last in ",.;:!?"
                and pos - 1 > match.end()
                and raw[pos - 2] in ")]}"
                and (pos - 2) not in matched_closes
            ):
                pos -= 1
            else:
                break
        if pos == match.end():
            out.append(raw[cursor:pos])
            cursor = pos
            continue
        out.append(raw[cursor:start])
        out.append(redact_url(raw[start:pos]))
        changed = True
        cursor = pos
    return ("".join(out), True) if changed else (raw, False)


class PublicDiagnosticError(Exception):
    """携带**固定公开文案**与稳定错误码的领域异常基类。

    与普通异常的区别：普通异常的消息由第三方库或不可信输入决定，:func:`safe_exception_text`
    只能塌缩成类型名；实现本契约的异常承诺**消息由封闭的错误码→文案映射重新生成**，
    不拼路径、原始 token、响应正文或下游异常消息，因而可以原样展示——读的人据此知道
    "哪一项校验没过"，而不是只看到一个 ``ValueError``。

    ★**继承本类不等于被信任**。Python 无法密封继承层次：任何代码都能继承它并让
    ``public_message`` 返回任意文本。放行与否由 :data:`_PUBLIC_DIAGNOSTIC_RENDERERS`
    的**精确类型**注册表决定（``type(exc)`` 精确匹配，不走 isinstance），未注册的一律
    塌缩成类型名。子类还必须让 ``public_message`` 由构造时校验过的 code 重新生成，
    **不能取自 ``str(self)`` / ``self.args``**——那两者可被事后改写。
    """

    @property
    def public_message(self) -> str:
        raise NotImplementedError

    @property
    def diagnostic_code(self) -> str:
        raise NotImplementedError


#: **精确类型** → 公开文案 renderer。只有登记在此的类型才允许把文案送出边界。
#: 由各异常模块在定义处调用 :func:`register_public_diagnostic` 填充（避免 redact 反向依赖它们）。
_PUBLIC_DIAGNOSTIC_RENDERERS: dict[type, "Callable[[BaseException], str]"] = {}


def register_public_diagnostic(
    exc_type: type, renderer: "Callable[[BaseException], str]"
) -> None:
    """登记一个可公开的异常类型及其文案 renderer。

    Args:
        exc_type: **精确**异常类型（子类不自动继承该信任）。
        renderer: 取该异常 → 固定公开文案；必须由校验过的 code 重新生成，不读 ``args``。
    """
    _PUBLIC_DIAGNOSTIC_RENDERERS[exc_type] = renderer


def safe_exception_text(
    exc: BaseException,
    *,
    include_message: bool = False,
) -> str:
    """Return an exception representation safe for logs and artifacts.

    Type-only output is the default because URL redaction cannot prove that
    arbitrary exception text contains no other credentials.
    """
    renderer = _PUBLIC_DIAGNOSTIC_RENDERERS.get(type(exc))
    if renderer is not None:
        # 精确类型命中才放行。用 type() 而非 isinstance：外部子类继承 PublicDiagnosticError
        # 就能覆写 public_message 返回任意文本，isinstance 会把它一并放行。
        return renderer(exc)
    exception_type = type(exc).__name__
    if not include_message:
        return exception_type

    message, _ = scrub_urls(str(exc))
    message, _ = scrub_pii(message)
    message = message.strip()
    return f"{exception_type}: {message}" if message else exception_type


def safe_exception_diagnostic(exc: BaseException, *, frame_limit: int = 5) -> str:
    """给出异常的**类型与调用位置**，但绝不含异常消息。

    ``logger.exception`` / ``exc_info=True`` 会把 traceback **连同 ``str(exc)``** 写进日志；
    第三方库（requests / json / ssl）的异常消息里常夹带完整 URL、响应正文片段、带 key 的
    查询串——只脱敏显式传入的 URL 参数堵不住这条路。本函数替代 traceback 转发：保留
    「哪一行、经什么调用路径失败」的排障线索（末 ``frame_limit`` 帧的文件名:行号:函数名），
    丢掉异常消息、源码行、绝对路径与异常链文本。

    Args:
        exc: 目标异常。
        frame_limit: 保留末几帧，默认 5。

    Returns:
        ``"RuntimeError at fetch.py:211:_download <- cli.py:468:main"``；
        无 traceback（未被 raise 过）时退化为纯类型名 ``"RuntimeError"``。
    """
    frames = traceback.extract_tb(exc.__traceback__)[-frame_limit:]
    where = " <- ".join(
        f"{os.path.basename(frame.filename)}:{frame.lineno}:{frame.name}" for frame in frames
    )
    exception_type = type(exc).__name__
    if not where:
        return exception_type
    return f"{exception_type} at {where}"

    @property
    def diagnostic_code(self) -> str:
        raise NotImplementedError
