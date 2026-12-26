"""跨平台 WebRTC 屏幕共享与商业 RTC 调证分析器（requires=[]）。

覆盖 APK/Snapshot/FakeContext 与 Web（HTML/JS/HAR）：提取商业 RTC 配置键（CONFIG_KEY）、
过滤公共 STUN 并产出私有 TURN/STUN Endpoint（domain|ip）与硬编码 TURN 凭据（BACKEND_CREDENTIAL）；
仅在复合高风险接管证据且未命中官方封存签名基线时产 HIGH Finding(id="RTC-SCREEN-SHARE-TAKEOVER")。
"""

from __future__ import annotations

import hmac, logging, re, xml.parsers.expat as expat  # noqa: E401
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxapk.analyzers._common import (BINARY_RESOURCE_SUFFIXES, EndpointCollector, app_so_paths, as_str_list, collect_dex_strings, collect_so_basenames, compile_rule_regex, sample_so_bytes, snippet_around, str_or_empty, truncate)
from fxapk.analyzers._rtc_helpers import (ADB_PAIR_RE, AGORA_CALL_RE, ICE_BUILDER_RE, ICE_FIELD_RE, ICE_OBJ_RE, ICE_SCHEMES, ICE_URI_RE, MAX_EVIDENCE_REFS, MAX_ICE_HOSTS, MAX_TURN_CREDS, MD5_HINT_RE, TURN_SCHEMES, XML_STR_RE, ZEGO_CALL_RE, cfg_fmt, has_extra_turn_host, has_ice_uri_context, has_local_ctx, has_unrelated_key_prefix, is_loopback_host, is_non_routable_host, iter_ice_uris, parse_ice_host, parse_port, resolve_meta_value, turn_pair, url_port_str, valid_hex)
from fxapk.core import infra
from fxapk.core.arsc_strings import extract_resource_strings
from fxapk.core.models import (ADVICE_INVESTIGATE, ADVICE_REVIEW, AnalyzerResult, Confidence, Evidence, EvidenceScope, Finding, Lead, LeadCategory, Severity, endpoint_value_matches_kind)
from fxapk.core.registry import BaseAnalyzer, load_rules
from fxapk.core.textutil import host_from_url
from fxapk.core.xmlutil import UnsafeXmlError, android_attr, safe_fromstring

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)
_RULES_NAME, _MAX_DEX_STRINGS, _MAX_EXP_CANDS, _MAX_GEN_CANDS, _SNIP = "rtc_providers", 1_000_000, 256, 256, 180
_MAX_ICE_HOSTS, _MAX_TURN_CREDS, _ICE_URI_RE, _ICE_FIELD_RE, _AGORA_CALL_RE = MAX_ICE_HOSTS, MAX_TURN_CREDS, ICE_URI_RE, ICE_FIELD_RE, AGORA_CALL_RE
_MAX_TFILES, _MAX_TBYTES, _MAX_TTOTAL, _SO_ASCII_RE = 300, 2 * 1024 * 1024, 16 * 1024 * 1024, re.compile(rb"[\x20-\x7e]{6,512}")
_MAX_SO, _MAX_SOBYTES, _MAX_SOTOTAL, _SO_WIN = 24, 2 * 1024 * 1024, 8 * 1024 * 1024, 256 * 1024
_TEXT_EXT = (".json", ".xml", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".html", ".htm", ".body", ".txt", ".properties", ".cfg", ".conf", ".ini", ".env", ".yaml", ".yml")
_TEXT_PRE = ("assets/", "res/raw/", "res/xml/", "web/")
_CAP_REASONS = frozenset({"missing_declaration", "declared_over_cap", "actual_over_cap", "decompression_budget"})


def _append_ev(evs: list[Evidence], ev: Evidence, *, by_snip: bool = False) -> None:
    if len(evs) >= MAX_EVIDENCE_REFS:
        return
    sig = (ev.source, ev.location, ev.snippet) if by_snip else (ev.source, ev.location)
    if all(((e.source, e.location, e.snippet) if by_snip else (e.source, e.location)) != sig for e in evs):
        evs.append(ev)


class _State:
    def __init__(self, rules: dict[str, Any], is_web: bool) -> None:
        self.rules, self.is_web, self.collector = rules, is_web, EndpointCollector()
        self.providers, self.turn_hosts, self.ice_hosts = set[str](), set[str](), set[str]()
        self.evs: dict[str, list[Evidence]] = {k: [] for k in ("screen", "wd_direct", "wd_debug", "wd_pair", "a11y", "rtc")}
        self.remote: dict[str, Evidence] = {}
        self.exp_cands: dict[tuple[str, str, str], tuple[dict[str, Any], str, list[Evidence]]] = {}
        self.gen_cands: dict[tuple[str, str, str], tuple[dict[str, Any], str, list[Evidence]]] = {}
        self.cand_raw_len: dict[tuple[str, str, str], int] = {}
        self.turn_creds: dict[tuple[str, str, str], list[Evidence]] = {}
        self.webrtc, self.stun_filtered, self.read_failed, self.budget_hit = False, 0, 0, False

    def ev(self, key: str, src: str, loc: str, snip: str) -> None:
        _append_ev(self.evs[key], _ev(src, loc, snip), by_snip=True)

    def add_cand(self, spec: dict[str, Any], val: str, is_exp: bool, ev: Evidence, raw_len: int = 0) -> None:
        key = (spec["pid"], spec["key"], val)
        bucket, cap = (self.exp_cands, _MAX_EXP_CANDS) if is_exp else (self.gen_cands, _MAX_GEN_CANDS)
        if key in bucket:
            _append_ev(bucket[key][2], ev)
            self.cand_raw_len[key] = min(self.cand_raw_len.get(key, raw_len), raw_len)
            return
        if len(bucket) >= cap:
            self.budget_hit = True
            return
        bucket[key] = (spec, val, [ev])
        self.cand_raw_len[key] = min(self.cand_raw_len.get(key, raw_len), raw_len)
        if is_exp:
            self.providers.add(spec["pid"])
            _append_ev(self.evs["rtc"], ev, by_snip=True)

    def add_turn_cred(self, host: str, user: str, pwd: str, ev: Evidence) -> None:
        key = (host, user, pwd)
        if key in self.turn_creds:
            _append_ev(self.turn_creds[key], ev)
        elif len(self.turn_creds) >= _MAX_TURN_CREDS:
            self.budget_hit = True
        else:
            self.turn_creds[key] = [ev]


def _ev(src: str, loc: str, snip: str) -> Evidence: return Evidence(source=src, location=loc, snippet=truncate(snip, _SNIP), scope=EvidenceScope.CASE_EVIDENCE)


def _load_ruleset(name: str) -> dict[str, Any]:
    raw = load_rules(_RULES_NAME)
    data: dict[str, Any] = raw if isinstance(raw, dict) else {}
    if raw and not isinstance(raw, dict):
        logger.warning("[%s] 规则顶层应为 dict，实际 %s", name, type(raw).__name__)
    sc: dict[str, Any] = v if isinstance(v := data.get("screen_capture_markers"), dict) else {}
    wd: dict[str, Any] = v if isinstance(v := data.get("wireless_debug_cues"), dict) else {}
    tr: dict[str, Any] = v if isinstance(v := data.get("turn_relay"), dict) else {}
    providers, kv_lookup = {}, {}
    for e in (x for x in (data.get("providers") or []) if isinstance(x, dict)):
        pid, where = str_or_empty(e.get("id")).lower(), str_or_empty(e.get("where_to_request"))
        if not (pid and where):
            continue
        specs: list[dict[str, Any]] = []
        for ks in (k for k in (e.get("keys") or []) if isinstance(k, dict)):
            kname, vre = str_or_empty(ks.get("key")).lower(), compile_rule_regex(ks.get("value_regex"), name, f"{pid}.val", flags=0)
            if kname and vre:
                kv_names = frozenset(n.lower() for n in as_str_list(ks.get("kv_names")))
                spec = {"pid": pid, "key": kname, "val_re": vre, "kv_names": kv_names, "explicit": frozenset(n.lower() for n in as_str_list(ks.get("explicit_kv_names"))), "exp_re": compile_rule_regex(ks.get("explicit_value_regex"), name, f"{pid}.{kname}.exp", flags=0), "bare_re": compile_rule_regex(ks.get("bare_regex"), name, f"{pid}.{kname}.bare", flags=0), "req_ctx": bool(ks.get("require_context", True)), "no_md5": bool(ks.get("reject_md5_like", False))}
                specs.append(spec)
                for kn in as_str_list(ks.get("kv_names")):
                    kv_lookup.setdefault(kn.lower(), []).append(spec)
        providers[pid] = {"name": str_or_empty(e.get("name")) or pid, "where": where, "keys": tuple(specs), "evidence": tuple(as_str_list(e.get("evidence_to_obtain"))), "markers": tuple(as_str_list(e.get("context_markers")))}
    alt = "|".join(re.escape(k) for k in sorted(kv_lookup, key=len, reverse=True))
    return {"providers": providers, "kv_lookup": kv_lookup, "kv_re": re.compile(rf"""(?i)(?<![A-Za-z0-9_.])["']?(?P<k>{alt})["']?\s*[:=]\s*(?:["'`](?P<qv>[^"'`\r\n]{{4,256}})["'`]|(?P<nv>[1-9]\d{{7,11}})(?!\d)|(?P<uv>[A-Za-z0-9_:/.-]{{8,256}})(?=$|[\s,;}}\]]))""") if alt else None, "stun_hosts": frozenset(h.lower() for h in as_str_list(data.get("public_stun_hosts"))), "stun_suffixes": tuple(s.lower() for s in as_str_list(data.get("public_stun_suffixes"))), "webrtc": tuple(as_str_list(data.get("webrtc_markers"))), "remote": tuple(as_str_list(data.get("remote_takeover_cues"))), "screen": tuple(as_str_list(sc.get("android")) + as_str_list(sc.get("web"))), "wd_direct": tuple(as_str_list(wd.get("direct_phrases"))), "wd_debug": tuple(as_str_list(wd.get("debug_terms"))), "wd_pair": tuple(as_str_list(wd.get("pairing_terms"))), "turn_where": str_or_empty(tr.get("where_to_request")) or "TURN 中继服务器所属云厂商 / IDC", "turn_ev": tuple(as_str_list(tr.get("evidence_to_obtain"))) or ("TURN 中继服务器云租户实名 KYC 与涉案时间窗连接日志",)}


def _is_official_signed_apk(ctx: "AnalysisContext", name: str) -> bool:
    from fxapk.core.registry import normalize_platform

    pkg, apk_str, raw_sha = (getattr(ctx, "package_name", "") or "").strip(), (getattr(ctx, "apk_path", "") or "").strip(), getattr(ctx, "sample_sha256", None)
    ctx_sha = raw_sha.strip().lower() if isinstance(raw_sha, str) else ""
    if normalize_platform(getattr(ctx, "platform", "android")) != "android" or not (pkg and apk_str and ctx_sha):
        return False
    try:
        from fxapk.core.apk_sig_verify import verify_apk_v2_v3_signature
        from fxapk.core.sideload_trust import load_trusted_signer_baseline
        entry = load_trusted_signer_baseline().match_package(pkg, exact_case=True)
        if not (entry and entry.verification_status == "verified_signer_pin" and entry.trusted_cert_sha256s and (apk_file := Path(apk_str)).is_file()):
            return False
        sig = verify_apk_v2_v3_signature(apk_file)
        sig_sha = sig.sample_sha256.strip().lower() if isinstance(sig.sample_sha256, str) else ""
        signers = frozenset(s.lower() for s in (*sig.all_verified_signer_sha256s, sig.signer_cert_sha256) if isinstance(s, str) and s)
        return bool(sig_sha and hmac.compare_digest(ctx_sha, sig_sha) and sig.verified and not sig.is_debug_cert and not sig.test_signer_reason and sig.signed_package_name and sig.signed_package_name == pkg and signers and signers <= entry.trusted_cert_sha256s)
    except Exception as exc:
        logger.warning("[%s] 校验官方签名基线失败（保守不豁免）：%s", name, type(exc).__name__)
        return False


def _add_ice_host(st: _State, scheme: str, raw_host: str, port_s: str | None, src: str, loc: str, snip: str, *, raw_len: int = 0) -> str | None:
    if (parsed := parse_ice_host(raw_host)) is None:
        return None
    host, kind, is_priv = parsed
    if scheme in ("stun", "stuns") and (host in st.rules["stun_hosts"] or host.endswith(st.rules["stun_suffixes"])):
        st.stun_filtered += 1
        return None
    if not endpoint_value_matches_kind(host, kind):
        return None
    if (is_ice := scheme in ICE_SCHEMES) and host not in st.ice_hosts:
        if len(st.ice_hosts) >= _MAX_ICE_HOSTS:
            st.budget_hit = True
            return None
        st.ice_hosts.add(host)
    st.collector.add(host, kind, _ev(src, loc, snip), is_cleartext=(scheme in ("stun", "turn", "ws", "http")), is_private=is_priv)
    st.collector.mark_tier(host, infra.domain_source_tier(loc, raw_len if src == "dex" else 0, context="web" if st.is_web else "apk"))
    if "rtc_protocol" not in (enr := st.collector.by_value[host].enrichment):
        enr["rtc_protocol"] = scheme
        if (port := parse_port(port_s)) is not None:
            enr["rtc_port"] = port
    if is_ice:
        st.ev("rtc", src, loc, snip)
    if scheme in TURN_SCHEMES and not is_loopback_host(host):
        st.turn_hosts.add(host)
    return host


def _record_kv(st: _State, raw_key: str, raw_val: str, src: str, loc: str, snip: str, *, ctx_text: str = "", span: tuple[int, int] = (0, 0), whole_cfg: bool = False) -> None:
    val, klow = raw_val.strip(), raw_key.strip().lower()
    if not val or "${" in val or "%s" in val or val.startswith("@") or MD5_HINT_RE.search(klow):
        return
    raw_len = len(ctx_text) if src == "dex" else 0
    for spec in st.rules["kv_lookup"].get(klow, ()):
        is_exp = klow in spec["explicit"]
        if (spec["val_re"].fullmatch(val) or (is_exp and spec["exp_re"] and spec["exp_re"].fullmatch(val))) and (not spec["no_md5"] or valid_hex(val)) and (not spec["req_ctx"] or is_exp or has_local_ctx(ctx_text, span[0], span[1], st.rules["providers"][spec["pid"]]["markers"], whole_cfg=whole_cfg)):
            st.add_cand(spec, val, is_exp, _ev(src, loc, snip), raw_len=raw_len)


def _scan_text(st: _State, text: str, src: str, loc: str) -> None:
    if not text:
        return
    low, provs, whole_cfg, raw_len = text.lower(), st.rules["providers"], src in ("resource", "web"), (len(text) if src == "dex" else 0)
    for pid, r in provs.items():
        if (hit := next((tok for tok in r["markers"] if tok in text), None)) is not None:
            st.providers.add(pid)
            st.ev("rtc", src, loc, hit)
    if (whit := next((tok for tok in st.rules["webrtc"] if tok in text), None)) is not None:
        st.webrtc = True
        st.ev("rtc", src, loc, whit)
    if ADB_PAIR_RE.search(text):
        st.ev("wd_direct", src, loc, "adb pair")
    for key in ("screen", "wd_direct", "wd_debug", "wd_pair"):
        for term in (t for t in st.rules[key] if t in text):
            st.ev(key, src, loc, term)
    st.remote.update({c: _ev(src, loc, c) for c in st.rules["remote"] if c in text and c not in st.remote})
    if any(p in low for p in ("stun:", "stuns:", "turn:", "turns:")):
        turn_hosts, cred_hosts, turn_omitted = set[str](), set[str](), False
        for m in iter_ice_uris(text, src, loc):
            scheme, snip = m.group("scheme").lower(), snippet_around(text, m, radius=48)
            if (host := _add_ice_host(st, scheme, m.group("host"), m.group("port"), src, loc, snip, raw_len=raw_len)) and scheme in TURN_SCHEMES:
                turn_hosts.add(host)
                if m.group("user") and m.group("pass"):
                    st.add_turn_cred(host, m.group("user"), m.group("pass"), _ev(src, loc, snip))
                    cred_hosts.add(host)
            elif scheme in TURN_SCHEMES and parse_ice_host(m.group("host")) is not None:
                turn_omitted = True
        if "{" in text and any(k in low for k in ("user", "cred", "pass")):
            for om in ICE_OBJ_RE.finditer(text):
                if ("turn:" in (blk := om.group(0)).lower() or "turns:" in blk.lower()) and all(pair := turn_pair(blk)):
                    for um in ICE_URI_RE.finditer(blk):
                        if has_ice_uri_context(blk, um, src, loc, (0, len(blk))) and um.group("scheme").lower() in TURN_SCHEMES and (ph := parse_ice_host(um.group("host"))) and ph[0] in st.ice_hosts:
                            st.add_turn_cred(ph[0], *pair, _ev(src, loc, blk))
                            cred_hosts.add(ph[0])
        if "iceserver" in low:
            for bm in ICE_BUILDER_RE.finditer(text):
                uri, u, c = bm.group("uri"), bm.group("u1") or bm.group("u2") or "", bm.group("p1") or bm.group("p2") or ""
                if (um := ICE_URI_RE.search(uri)) and has_ice_uri_context(uri, um, src, loc) and u and c and (ph := parse_ice_host(um.group("host"))) and ph[0] in st.ice_hosts:
                    st.add_turn_cred(ph[0], u, c, _ev(src, loc, bm.group(0)))
                    cred_hosts.add(ph[0])
        if len(turn_hosts) == 1 and not turn_omitted and not (turn_hosts & cred_hosts) and not has_extra_turn_host(text, turn_hosts) and all(pair := turn_pair(text, prefixed=True, fmt=cfg_fmt(loc))):
            st.add_turn_cred(next(iter(turn_hosts)), *pair, _ev(src, loc, text[:_SNIP]))
    if (kv_re := st.rules["kv_re"]) is not None and ("=" in text or ":" in text) and any(k in low for k in st.rules["kv_lookup"]):
        for m in kv_re.finditer(text):
            _record_kv(st, m.group("k"), m.group("qv") or m.group("nv") or m.group("uv") or "", src, loc, snippet_around(text, m, radius=48), ctx_text=text, span=m.span(), whole_cfg=whole_cfg)
    if "<string" in low:
        for m in XML_STR_RE.finditer(text):
            _record_kv(st, m.group(1), m.group(2), src, loc, m.group(0), ctx_text=text, span=m.span(), whole_cfg=whole_cfg)
    if any(k in low for k in ("rtcengine", "agoraclient")) and "agora" in provs:
        for m in AGORA_CALL_RE.finditer(text):
            if (val := m.group("v1") or m.group("v2") or "") and valid_hex(val) and not MD5_HINT_RE.search(text[max(0, m.start() - 64) : min(len(text), m.end() + 32)]) and has_local_ctx(text, m.start(), m.end(), provs["agora"]["markers"], whole_cfg=whole_cfg, ci=True):
                st.add_cand(provs["agora"]["keys"][0], val, False, _ev(src, loc, m.group(0)), raw_len=raw_len)
    if "zego" in low and "zego" in provs:
        zk = provs["zego"]["keys"]
        for m in ZEGO_CALL_RE.finditer(text):
            if has_local_ctx(text, m.start(), m.end(), provs["zego"]["markers"], whole_cfg=whole_cfg):
                ev = _ev(src, loc, m.group(0))
                st.add_cand(zk[0], m.group("id"), False, ev, raw_len=raw_len)
                if m.group("sign") and len(zk) > 1 and valid_hex(m.group("sign")):
                    st.add_cand(zk[1], m.group("sign"), False, ev, raw_len=raw_len)
    if ("1400" in text or "1600" in text) and "trtc" in provs and (ts := provs["trtc"]["keys"][0])["bare_re"]:
        for m in ts["bare_re"].finditer(text):
            if has_local_ctx(text, m.start(), m.end(), provs["trtc"]["markers"], whole_cfg=whole_cfg) and not has_unrelated_key_prefix(text, m.start(), ts["kv_names"]):
                st.add_cand(ts, m.group(0), False, _ev(src, loc, snippet_around(text, m, radius=40)), raw_len=raw_len)


class RtcScreenShareAnalyzer(BaseAnalyzer):
    """跨平台 WebRTC 屏幕共享与商业 RTC 调证分析器。"""

    name: str = "rtc_screen_share"
    meta_key_categories = {"dex_strings_truncated": "coverage", "rtc_screen_share": "signal", "rtc_screen_share_read_failed": "coverage", "rtc_screen_share_budget_exhausted": "coverage"}
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []

    def _read_bounded(self, ctx: "AnalysisContext", path: str, limit: int, st: _State) -> bytes | None:
        try:
            if callable(bd := getattr(ctx, "read_file_bounded", None)) and isinstance(res := bd(path, limit), tuple) and len(res) == 2:
                if isinstance(res[0], (bytes, bytearray)):
                    return bytes(res[0][:limit])
                if (reason := str(res[1] or "").strip().lower()) in _CAP_REASONS:
                    st.budget_hit = True
                elif reason:
                    logger.warning("[%s] 有界读取失败：%s（%s）", self.name, path, reason)
                    st.read_failed += 1
                return None
            if (isinstance(decl := ctx.declared_size(path), int) and decl > limit) or (isinstance(raw := ctx.read_file(path), (bytes, bytearray)) and len(raw) > limit):
                st.budget_hit = True
                return None
            return bytes(raw) if isinstance(raw, (bytes, bytearray)) else None
        except Exception as exc:
            logger.warning("[%s] 读取文件失败：%s（%s）", self.name, path, type(exc).__name__)
            st.read_failed += 1
            return None

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        from fxapk.core.registry import normalize_platform

        platform = normalize_platform(getattr(ctx, "platform", "android"))
        result, st = AnalyzerResult(analyzer=self.name), _State(_load_ruleset(self.name), platform == "web")
        for s in collect_dex_strings(ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result)[1]:
            _scan_text(st, s, "dex", "dex_strings")
        if platform == "android":
            self._scan_android(ctx, st)
        self._scan_files_and_har(ctx, st, result)
        self._emit(ctx, st, result)
        return result

    def _scan_android(self, ctx: "AnalysisContext", st: _State) -> None:
        arsc = None
        try:
            arsc = extract_resource_strings(ctx)
            st.read_failed += int(bool(arsc.arsc_read_failed))
            st.budget_hit = st.budget_hit or bool(arsc.arsc_oversize_skipped or arsc.strings_truncated or arsc.typed_truncated or arsc.structure_truncated)
            for _rid, kn, val in arsc.entries:
                _record_kv(st, kn, val, "resource", f"resources.arsc:{kn}", f"{kn}={val}", ctx_text=val, span=(0, len(val)))
                _scan_text(st, val, "resource", f"resources.arsc:{kn}")
        except Exception as exc:
            logger.warning("[%s] 扫描 resources.arsc 失败：%s", self.name, type(exc).__name__)
            st.read_failed += 1
        try:
            for p in (x for x in (ctx.permissions() or []) if isinstance(x, str)):
                if k := ("screen" if "FOREGROUND_SERVICE_MEDIA_PROJECTION" in p else ("a11y" if "BIND_ACCESSIBILITY_SERVICE" in p else "")):
                    st.ev(k, "manifest", "AndroidManifest.xml", p)
            for c in (*(comps := ctx.components()).services, *comps.activities, *comps.receivers):
                if k := ("screen" if ("mediaprojection" in (cl := c.name.lower()) or "screenshare" in cl) else ("a11y" if "accessibilityservice" in cl else "")):
                    st.ev(k, "manifest", c.name, c.name)
        except Exception as exc:
            logger.warning("[%s] 读取权限或组件失败：%s", self.name, type(exc).__name__)
        if xml_text := (getattr(ctx, "manifest_xml", "") or "").strip():
            try:
                for el in safe_fromstring(xml_text).iter():
                    tag = el.tag.rsplit("}", 1)[-1]
                    if tag == "meta-data" and (nm := (android_attr(el, "name") or "").strip()) and (resolved := resolve_meta_value(android_attr(el, "value"), android_attr(el, "resource"), arsc)):
                        pos = max(0, xml_text.find(nm))
                        _record_kv(st, nm, resolved, "manifest", f"meta-data[{nm}]", f"{nm}={resolved}", ctx_text=xml_text, span=(pos, pos + len(nm)), whole_cfg=True)
                    elif tag == "service":
                        if "mediaprojection" in (fst := android_attr(el, "foregroundServiceType") or "").lower():
                            st.ev("screen", "manifest", "AndroidManifest.xml", f"foregroundServiceType={fst}")
                        if "BIND_ACCESSIBILITY_SERVICE" in (android_attr(el, "permission") or ""):
                            st.ev("a11y", "manifest", "AndroidManifest.xml", "BIND_ACCESSIBILITY_SERVICE")
            except (UnsafeXmlError, expat.ExpatError) as exc:
                logger.warning("[%s] 解析 manifest XML 失败：%s", self.name, type(exc).__name__)
                st.read_failed += 1
        for base, path in collect_so_basenames(ctx, self.name).items():
            for pid in (p for p, r in st.rules["providers"].items() if any(m.lower() in base for m in r["markers"] if m.lower().startswith("lib"))):
                st.providers.add(pid)
                st.ev("rtc", "native", path, base)
        so_total, cues = 0, (*st.rules["wd_direct"], *st.rules["wd_debug"], *st.rules["wd_pair"], *st.rules["remote"])
        for path in app_so_paths(ctx, self.name, max_libs=_MAX_SO):
            if so_total >= _MAX_SOTOTAL:
                st.budget_hit = True
                break
            if raw := self._read_bounded(ctx, path, min(_MAX_SOBYTES, _MAX_SOTOTAL - so_total), st):
                so_total, sampled = so_total + len(raw), sample_so_bytes(raw, _SO_WIN)
                _scan_text(st, b"\n".join(_SO_ASCII_RE.findall(sampled)).decode("ascii", errors="replace"), "native", path)
                if hits := [c for c in cues if c.encode("utf-8") in sampled]:
                    _scan_text(st, "\n".join(hits), "native", path)

    def _scan_files_and_har(self, ctx: "AnalysisContext", st: _State, result: AnalyzerResult) -> None:
        scanned, total, attempts, src = 0, 0, 0, ("web" if st.is_web else "resource")
        def _consume(data: bytes, source: str, loc: str) -> bool:
            nonlocal scanned, total
            if scanned >= _MAX_TFILES or total >= _MAX_TTOTAL:
                st.budget_hit = True
                return False
            chunk = data[: min(_MAX_TBYTES, _MAX_TTOTAL - total)]
            st.budget_hit, scanned, total = (st.budget_hit or len(chunk) < len(data)), scanned + 1, total + len(chunk)
            _scan_text(st, chunk.decode("utf-8", errors="replace"), source, loc)
            return True
        try:
            paths = sorted(p for p in ctx.list_files() if isinstance(p, str))
        except Exception as exc:
            logger.warning("[%s] 列举文件失败：%s", self.name, type(exc).__name__)
            st.read_failed += 1
            return
        for path in paths:
            low = path.replace("\\", "/").lower()
            if low in ("androidmanifest.xml", "resources.arsc") or low.endswith(BINARY_RESOURCE_SUFFIXES) or low.endswith((".har", ".har.json")) or not (low.endswith(_TEXT_EXT) or low.startswith(_TEXT_PRE)):
                continue
            if scanned >= _MAX_TFILES or total >= _MAX_TTOTAL or attempts >= _MAX_TFILES * 2:
                st.budget_hit = True
                break
            attempts += 1
            if (raw := self._read_bounded(ctx, path, min(_MAX_TBYTES, _MAX_TTOTAL - total), st)) and not _consume(raw, src, path):
                break
        if not st.is_web:
            return
        try:
            from fxapk.analyzers.web_har import decode_har_evidence
            har_res, bodies = decode_har_evidence(ctx)
            st.read_failed += int(har_res.meta.get("web_har_read_failed", 0) or 0) + int(bool(har_res.meta.get("web_har_list_failed"))) + int(bool(har_res.error))
            st.budget_hit = st.budget_hit or bool(har_res.meta.get("web_har_content_truncated") or har_res.meta.get("web_har_files_truncated") or har_res.meta.get("web_har_items_truncated"))
            for b in bodies:
                result.evidence_inputs[b.location], st.budget_hit = b.provenance(), (st.budget_hit or b.body_truncated)
                if not _consume(b.data, "web", b.location):
                    break
        except Exception as exc:
            logger.warning("[%s] 解码 Web HAR 失败：%s", self.name, type(exc).__name__)
            st.read_failed += 1

    def _emit(self, ctx: "AnalysisContext", st: _State, result: AnalyzerResult) -> None:
        merged: dict[tuple[str, str, str], tuple[dict[str, Any], str, list[Evidence]]] = {}
        for spec, val, evs in (*st.exp_cands.values(), *st.gen_cands.values()):
            slot = merged.setdefault((spec["pid"], spec["key"], val), (spec, val, []))
            for ev in evs:
                _append_ev(slot[2], ev)
        for ckey, (spec, val, evs) in merged.items():
            pid, key = spec["pid"], spec["key"]
            rule, advice = st.rules["providers"][pid], ADVICE_INVESTIGATE
            st.providers.add(pid)
            if key == "signaling_url" and (host := host_from_url(val)):
                _add_ice_host(st, val.split("://", 1)[0].lower(), host, url_port_str(val), evs[0].source, evs[0].location, val, raw_len=st.cand_raw_len.get(ckey, 0))
                advice = ADVICE_REVIEW if is_non_routable_host(host) else ADVICE_INVESTIGATE
            result.leads.append(Lead(category=LeadCategory.CONFIG_KEY, value=f"{pid}:{key}={val}", subject=rule["where"], where_to_request=rule["where"], evidence_to_obtain=list(rule["evidence"]), confidence=Confidence.HIGH, source_refs=evs, notes=f"商业实时音视频（{rule['name']}）配置键静态提取；原值仅留存本地报告与调证文书。", advice=advice))
        result.leads.extend(Lead(category=LeadCategory.BACKEND_CREDENTIAL, value=f"webrtc_turn:{h}={u}:{c}", subject=None, where_to_request=st.rules["turn_where"], evidence_to_obtain=list(st.rules["turn_ev"]), confidence=Confidence.HIGH, source_refs=evs, notes="静态提取的 WebRTC TURN 中继硬编码凭据；仅供有权机关依法核查服务器归属与日志，严禁未授权使用。", advice=(ADVICE_REVIEW if is_non_routable_host(h) else ADVICE_INVESTIGATE)) for (h, u, c), evs in sorted(st.turn_creds.items()))
        result.endpoints = st.collector.endpoints({"domain": 0, "ip": 1, "url": 2})
        has_rtc, has_screen = bool(st.providers or st.webrtc or st.ice_hosts), bool(st.evs["screen"])
        has_wd = bool(st.evs["wd_direct"] or (st.evs["wd_debug"] and st.evs["wd_pair"]))
        reasons = [m for cond, m in ((has_wd and (has_rtc or has_screen), "无线调试配对诱导 + RTC/屏幕共享能力"), (bool(st.turn_hosts) and has_screen and (has_wd or bool(st.evs["a11y"]) or bool(st.remote)), "私有自建 TURN 中继 + 屏幕采集 + 高风险接管信号"), (has_rtc and has_screen and (bool(st.evs["a11y"]) or len(st.remote) >= 2), "RTC + 屏幕共享 + 无障碍或高特异性远程协助控制特征")) if cond]
        official_suppressed = takeover_emitted = False
        if reasons and not (official_suppressed := _is_official_signed_apk(ctx, self.name)):
            evs = [e for k in ("wd_direct", "wd_debug", "wd_pair", "screen", "a11y") for e in st.evs[k][:2]] + st.evs["rtc"][:4] + list(st.remote.values())[:3]
            result.findings.append(Finding(id="RTC-SCREEN-SHARE-TAKEOVER", title="检测到高风险 WebRTC 屏幕共享远程接管组合特征", severity=Severity.HIGH, category="remote_takeover", description="命中复合远程接管证据链：" + "；".join(reasons) + "。", recommendation="优先结合商业 RTC AppID、私有 TURN 中继归属与屏幕共享控制链核查开户主体与涉案时间窗连接 IP 日志。", evidences=evs, confidence=Confidence.HIGH))
            takeover_emitted = True
        if st.read_failed:
            result.meta["rtc_screen_share_read_failed"] = st.read_failed
        if st.budget_hit:
            result.meta["rtc_screen_share_budget_exhausted"] = True
        if has_rtc or has_screen or has_wd or st.stun_filtered or takeover_emitted:
            result.meta["rtc_screen_share"] = {"providers": sorted(st.providers), "commercial_key_count": len(merged), "private_ice_relay_count": len(st.ice_hosts), "turn_credential_count": len(st.turn_creds), "public_stun_filtered_count": st.stun_filtered, "has_screen_capture": has_screen, "has_wireless_debug_cue": has_wd, "takeover_finding_emitted": takeover_emitted, "official_signer_suppressed": official_suppressed}
