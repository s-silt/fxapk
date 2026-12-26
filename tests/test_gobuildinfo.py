"""Go buildinfo 解析 + 注入凭据的脱敏。

★这一层的安全红线与别处不同：``-ldflags -X`` 注入的值可能是活体私钥（实测样本里就是
一份可用的 RSA 私钥）。那是能解控制面流量的凭据，把它写进 report.json 等于把凭据分发
出去——本地留存也不行。所以不是"digest --redact 时遮蔽"，是**在解析处就不留原值**。
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import json
import random

import pytest

from fxapk.core.gobuildinfo import (
    _INFO_END,
    _INFO_START,
    GoBuildInfo,
    fingerprint_embedded_secret,
    parse_go_buildinfo,
)

_FAKE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    + "\n".join(["QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 2] * 20)
    + "\n-----END RSA PRIVATE KEY-----\n"
)
_FAKE_B64 = base64.b64encode(_FAKE_PEM.encode()).decode()


def _make_blob(modinfo: str) -> bytes:
    return b"\x00\x00go1.25.0\x00" + _INFO_START + modinfo.encode() + _INFO_END + b"\x00"


def test_parses_version_module_replace_and_deps() -> None:
    info = parse_go_buildinfo(_make_blob(
        "path\tgobind/gobind\n"
        "mod\tgobind\t(devel)\n"
        "dep\tgithub.com/example/lib\tv1.2.3\th1:abc\n"
        "=>\tD:\\workspace\\project\n"
        "build\t-buildmode=c-shared\n"
    ))
    assert info is not None
    assert info.go_version == "go1.25.0"
    assert info.main_path == "gobind/gobind"
    assert "gobind" in info.main_module
    assert info.replaces == ["D:\\workspace\\project"]
    assert any("github.com/example/lib" in d for d in info.deps)
    assert info.build_settings["-buildmode"] == "c-shared"


def test_injected_private_key_never_appears_in_output() -> None:
    """★核心红线：注入值原样不得出现在返回结构的任何角落。"""
    modinfo = (
        "path\tgobind/gobind\n"
        f'build\t-ldflags="-X example/sdk.EmbeddedPrivateKeyB64={_FAKE_B64}"\n'
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None

    blob = json.dumps({
        "replaces": info.replaces, "deps": info.deps,
        "build_settings": info.build_settings, "ldflags_x": info.ldflags_x,
    }, ensure_ascii=False)

    # 用真实注入值本身去查，而不是猜特征——base64 形态不含 "BEGIN RSA PRIVATE KEY"，
    # 只查明文特征会漏掉 build_settings 里那份完整原值（实测踩过）。
    assert _FAKE_B64 not in blob, "完整原值泄露"
    assert _FAKE_B64[:64] not in blob, "原值前缀泄露"
    assert "BEGIN RSA PRIVATE KEY" not in blob


def test_ldflags_setting_itself_is_redacted() -> None:
    """★同一个值在 build_settings 的 -ldflags 命令行里还有一份——那条也要抹。"""
    info = parse_go_buildinfo(_make_blob(
        f'build\t-ldflags="-X example/sdk.KeyB64={_FAKE_B64}"\n'
    ))
    assert info is not None
    ldflags = info.build_settings.get("-ldflags", "")
    assert _FAKE_B64 not in ldflags
    assert "<redacted:" in ldflags


def test_fingerprint_carries_enough_to_match_across_samples() -> None:
    """指纹要足以跨样本比对同一份凭据，同时不泄露内容。"""
    fp = fingerprint_embedded_secret("sdk.EmbeddedPrivateKeyB64", _FAKE_B64)
    assert fp["kind"] == "private_key_pem_base64"
    assert fp["length"] == len(_FAKE_B64)
    assert fp["sha256"] == hashlib.sha256(_FAKE_B64.encode()).hexdigest()
    assert fp["decoded_sha256"] == hashlib.sha256(_FAKE_PEM.encode()).hexdigest()
    assert "value" not in fp, "敏感值不得带 value 字段"


def test_non_sensitive_injection_keeps_value() -> None:
    """版本号这类注入留明文才有用——不能一刀切全抹。"""
    info = parse_go_buildinfo(_make_blob(
        'build\t-ldflags="-X main.BuildVersion=1.4.2"\n'
    ))
    assert info is not None
    entry = next(x for x in info.ldflags_x if x["var"] == "main.BuildVersion")
    assert entry["value"] == "1.4.2"
    assert info.build_settings["-ldflags"].count("1.4.2") == 1


def test_sensitive_by_variable_name_even_when_value_is_opaque() -> None:
    info = parse_go_buildinfo(_make_blob(
        'build\t-ldflags="-X main.ApiToken=zzzz1111"\n'
    ))
    assert info is not None
    entry = next(x for x in info.ldflags_x if x["var"] == "main.ApiToken")
    assert entry["kind"] == "sensitive_by_name"
    assert "value" not in entry
    assert "zzzz1111" not in info.build_settings["-ldflags"]


def test_all_ldflags_x_spellings_are_fingerprinted() -> None:
    """★Go 接受多种 -X 写法，漏认一种，该注入值就拿不到指纹、原文还留在 build_settings。

    「所有注入值在解析处即脱敏」是这一层的契约，不能只对最常见的写法成立。
    """
    variants = [
        f'build\t-ldflags="-X sdk.KeyA={_FAKE_B64}"\n',           # -X 空格分隔
        f'build\t-ldflags=-X=sdk.KeyB={_FAKE_B64}\n',              # -X= 等号分隔
        f"build\t-ldflags=-X 'sdk.KeyC={_FAKE_B64}'\n",            # 整体单引号
        f'build\t-ldflags=-X "sdk.KeyD={_FAKE_B64}"\n',            # 整体双引号
        f"build\t-ldflags=-X sdk.KeyE='{_FAKE_B64}'\n",            # 值带单引号
    ]
    for i, modinfo in enumerate(variants):
        info = parse_go_buildinfo(_make_blob(modinfo))
        assert info is not None, i
        assert info.ldflags_x, f"写法 {i} 未被识别，注入值静默漏掉指纹"
        entry = info.ldflags_x[0]
        assert entry["kind"] == "private_key_pem_base64", (i, entry)
        assert entry["length"] == len(_FAKE_B64), (i, entry["length"])
        assert "value" not in entry, i
        blob = repr(info.build_settings) + repr(info.ldflags_x)
        assert _FAKE_B64 not in blob, f"写法 {i} 的原值泄露到 build_settings"


def test_non_go_binary_returns_none() -> None:
    assert parse_go_buildinfo(b"\x7fELF" + b"\x00" * 512) is None


def test_oversized_modinfo_is_bounded() -> None:
    """超大 modinfo 不解析——但仍把 Go 版本带出来（廉价且有用）。"""
    info = parse_go_buildinfo(_make_blob("build\tx=" + "A" * 200_000 + "\n"))
    assert info is not None
    assert info.go_version == "go1.25.0"
    assert not info.build_settings


def test_never_raises_on_garbage() -> None:
    for blob in (b"", b"go1.25.0", _INFO_START, _INFO_END + _INFO_START,
                 _INFO_START + b"\xff\xfe" * 100 + _INFO_END):
        parse_go_buildinfo(blob)  # 不抛即通过


def test_multiline_and_spaced_quoted_ldflags_pem_fully_redacted() -> None:
    """外层引号包裹的含空格/跨行 PEM 私钥须零字节残留并保留 decoded_sha256 指纹。"""
    spaced_pem = "-----BEGIN RSA PRIVATE KEY----- AAAA BBBB CCCC== -----END RSA PRIVATE KEY-----"
    spaced_pem_dq = "-----BEGIN EC PRIVATE KEY----- DDDD EEEE FFFF== -----END EC PRIVATE KEY-----"
    cases = [
        (f"build\t-ldflags=-X 'main.pem={spaced_pem}'\n", ("AAAA", "BBBB", "CCCC=="), spaced_pem),
        (f'build\t-ldflags=-X="main.pem={spaced_pem_dq}"\n', ("DDDD", "EEEE", "FFFF=="), spaced_pem_dq),
        (f"build\t-ldflags=-X 'main.pem={_FAKE_PEM}'\n", ("QUJDREVGR0h",), _FAKE_PEM),
    ]
    for modinfo, forbidden_tokens, raw_pem in cases:
        info = parse_go_buildinfo(_make_blob(modinfo))
        assert info is not None
        assert info.ldflags_x
        entry = info.ldflags_x[0]
        assert entry["var"] == "main.pem"
        assert entry["kind"] == "private_key_pem"
        assert entry["decoded_sha256"] == hashlib.sha256(raw_pem.encode("utf-8")).hexdigest()
        assert "value" not in entry
        serialized = json.dumps(
            {"build_settings": info.build_settings, "ldflags_x": info.ldflags_x},
            ensure_ascii=False,
        )
        assert "PRIVATE KEY" not in serialized
        assert "<redacted:pem-private-key:sha256=" in info.build_settings["-ldflags"]
        for tok in forbidden_tokens:
            assert tok not in serialized


def test_build_settings_pem_block_guard_redacts_non_ldflags_and_truncated() -> None:
    """任意 build_settings 字段及截断未闭合 PEM 块均被兜底替换，零私钥正文残留。"""
    truncated_pem = "-----BEGIN PRIVATE KEY----- SECRETBODY12345"
    modinfo = (
        f"build\tCGO_CFLAGS={_FAKE_PEM}\n"
        f"build\tEXTRA_FLAG={truncated_pem}\n"
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    assert "<redacted:pem-private-key:sha256=" in info.build_settings["CGO_CFLAGS"]
    assert "QUJDREVGR0h" not in info.build_settings["CGO_CFLAGS"]
    assert "PRIVATE KEY" not in info.build_settings["CGO_CFLAGS"]
    assert "<redacted:pem-private-key:sha256=" in info.build_settings["EXTRA_FLAG"]
    assert "SECRETBODY12345" not in info.build_settings["EXTRA_FLAG"]


def test_header_only_and_full_pem_coexist_and_crlf_digest_preserved() -> None:
    """首个 -X 仅含 PEM 头时不得破坏后续完整私钥头；CRLF 私钥摘要须与原始字节一致。"""
    crlf_pem = _FAKE_PEM.replace("\n", "\r\n")
    modinfo = (
        "build\t-ldflags=-X 'main.hdr=-----BEGIN RSA PRIVATE KEY-----' "
        f"EXTRA={crlf_pem}\r\n"
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    ldflags = info.build_settings["-ldflags"]
    assert "QUJDREVGR0h" not in ldflags
    assert "PRIVATE KEY" not in ldflags
    assert ldflags.count("<redacted:pem-private-key:sha256=") == 2

    crlf_mod = f"build\t-ldflags=-X 'main.crlf={crlf_pem}'\r\n"
    crlf_info = parse_go_buildinfo(_make_blob(crlf_mod))
    assert crlf_info is not None and crlf_info.ldflags_x
    expected_sha = hashlib.sha256(crlf_pem.encode("utf-8")).hexdigest()
    assert crlf_info.ldflags_x[0]["decoded_sha256"] == expected_sha
    assert crlf_info.ldflags_x[0]["sha256"] == expected_sha
    assert "QUJDREVGR0h" not in crlf_info.build_settings["-ldflags"]

    unquoted_pem = "-----BEGIN RSA PRIVATE KEY----- AAAA BBBB -----END RSA PRIVATE KEY-----"
    unquoted_mod = f"build\t-ldflags=-X main.secret={unquoted_pem}\n"
    unquoted_info = parse_go_buildinfo(_make_blob(unquoted_mod))
    assert unquoted_info is not None and unquoted_info.ldflags_x
    assert unquoted_info.ldflags_x[0]["kind"] == "private_key_pem"
    assert (
        unquoted_info.ldflags_x[0]["decoded_sha256"]
        == hashlib.sha256(unquoted_pem.encode("utf-8")).hexdigest()
    )
    unquoted_out = json.dumps(
        {"build_settings": unquoted_info.build_settings, "ldflags_x": unquoted_info.ldflags_x},
        ensure_ascii=False,
    )
    assert "AAAA" not in unquoted_out and "BBBB" not in unquoted_out and "PRIVATE KEY" not in unquoted_out
    assert "<redacted:pem-private-key:sha256=" in unquoted_info.build_settings["-ldflags"]

    # 敏感 -X 值内 PEM 前缀/后缀须随整值一并抹除；完整 PEM 后紧跟截断 PEM 亦须独立脱敏。
    mixed_mod = (
        f"build\t-ldflags=-X 'main.secret=PREFIXPASS {unquoted_pem} SUFFIXPASS'\n"
        f"build\tBOTH={unquoted_pem} -----BEGIN PRIVATE KEY----- TAILSECRET999\n"
    )
    mixed_info = parse_go_buildinfo(_make_blob(mixed_mod))
    assert mixed_info is not None
    mixed_ldflags = mixed_info.build_settings["-ldflags"]
    assert "PREFIXPASS" not in mixed_ldflags and "SUFFIXPASS" not in mixed_ldflags
    assert "PRIVATE KEY" not in mixed_ldflags and "AAAA" not in mixed_ldflags
    both_val = mixed_info.build_settings["BOTH"]
    assert "TAILSECRET999" not in both_val and "PRIVATE KEY" not in both_val
    assert both_val.count("<redacted:pem-private-key:sha256=") == 2


#: PEM 正文里恰以各记录前缀开头的续行；每段正文都是可单独检索的合成标记。
_PREFIXED_BODY_LINES = (
    "BODYSEGPLAIN0001",
    "build\tBODYSEGKEY0002=BODYSEGVAL0003",
    "dep\tBODYSEGDEP0004\tv0.0.4",
    "mod\tBODYSEGMOD0005\tv0.0.5",
    "path\tBODYSEGPATH0006",
    "=>\tBODYSEGREPL0007",
    "go\tBODYSEGGO0008",
)
_PREFIXED_BODY_TOKENS = (
    "BODYSEGPLAIN0001", "BODYSEGKEY0002", "BODYSEGVAL0003", "BODYSEGDEP0004",
    "BODYSEGMOD0005", "BODYSEGPATH0006", "BODYSEGREPL0007", "BODYSEGGO0008",
)


def _assert_no_pem_body_residue(info: GoBuildInfo) -> None:
    serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
    for token in _PREFIXED_BODY_TOKENS:
        assert token not in serialized, f"PEM 正文残留：{token}"
    assert "PRIVATE KEY" not in serialized


def test_pem_body_lines_starting_with_record_prefix_stay_inside_redacted_block() -> None:
    """跨行 PEM 正文中以 ``build\t`` 等记录前缀开头的续行不得被拆成新记录外泄。"""
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join(_PREFIXED_BODY_LINES)
        + "\n-----END RSA PRIVATE KEY-----"
    )
    modinfo = (
        "path\tgobind/gobind\n"
        f"build\t-ldflags=-X 'main.pem={pem}'\n"
        "build\tGOOS=linux\n"
        "dep\texample.test/realdep\tv1.2.3\n"
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    _assert_no_pem_body_residue(info)
    # END 行并入后恢复按前缀切分：其后的真实记录照常解析，正文行未混入任何字段。
    assert set(info.build_settings) == {"-ldflags", "GOOS"}
    assert info.build_settings["GOOS"] == "linux"
    assert info.main_path == "gobind/gobind"
    assert info.main_module == ""
    assert info.deps == ["example.test/realdep v1.2.3"]
    assert info.replaces == []
    expected_sha = hashlib.sha256(pem.encode("utf-8")).hexdigest()
    assert info.build_settings["-ldflags"] == (
        f"-X 'main.pem=<redacted:pem-private-key:sha256={expected_sha}>'"
    )
    assert len(info.ldflags_x) == 1
    entry = info.ldflags_x[0]
    assert entry["var"] == "main.pem"
    assert entry["kind"] == "private_key_pem"
    assert entry["decoded_sha256"] == expected_sha
    assert "value" not in entry


@pytest.mark.parametrize("closing_quote", ["'", ""])
def test_unclosed_pem_with_record_prefixed_body_lines_leaves_no_residue(closing_quote: str) -> None:
    """没有 END 行时剩余各行全部并入待脱敏块：正文不得进入 build_settings 键名或其它字段。"""
    unclosed = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(_PREFIXED_BODY_LINES)
    modinfo = (
        "path\tgobind/gobind\n"
        f"build\t-ldflags=-X 'main.pem={unclosed}{closing_quote}\n"
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    _assert_no_pem_body_residue(info)
    assert set(info.build_settings) == {"-ldflags"}
    assert "<redacted:pem-private-key:sha256=" in info.build_settings["-ldflags"]
    assert info.main_path == "gobind/gobind"
    assert info.main_module == ""
    assert info.deps == []
    assert info.replaces == []


def _long_fake_pem(tail: str) -> str:
    shared = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(
        ["QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 2] * 70
    )
    assert len(shared) > 4096
    return f"{shared}\n{tail}\n-----END RSA PRIVATE KEY-----\n"


def test_long_pem_fingerprint_covers_bytes_beyond_display_limit() -> None:
    """超过 4096 字符的 PEM：decoded 指纹按完整值计算，前缀相同、其后不同的私钥指纹不同。"""
    pem_a = _long_fake_pem("TAILSEGMENTAAAA")
    pem_b = _long_fake_pem("TAILSEGMENTBBBB")
    assert pem_a[:4096] == pem_b[:4096] and pem_a != pem_b

    fp_a = fingerprint_embedded_secret("main.pem", pem_a)
    fp_b = fingerprint_embedded_secret("main.pem", pem_b)
    assert fp_a["kind"] == fp_b["kind"] == "private_key_pem"
    assert fp_a["decoded_sha256"] == hashlib.sha256(pem_a.encode("utf-8")).hexdigest()
    assert fp_b["decoded_sha256"] == hashlib.sha256(pem_b.encode("utf-8")).hexdigest()
    assert fp_a["decoded_length"] == len(pem_a.encode("utf-8"))
    assert fp_a["decoded_sha256"] != fp_b["decoded_sha256"]
    # 展示类字段的长度限制不变。
    assert fp_a["length"] == 4096
    assert "value" not in fp_a

    b64_a = base64.b64encode(pem_a.encode("utf-8")).decode("ascii")
    b64_b = base64.b64encode(pem_b.encode("utf-8")).decode("ascii")
    assert len(b64_a) > 4096 and b64_a[:4096] == b64_b[:4096]
    fp_b64_a = fingerprint_embedded_secret("sdk.EmbeddedPrivateKeyB64", b64_a)
    fp_b64_b = fingerprint_embedded_secret("sdk.EmbeddedPrivateKeyB64", b64_b)
    assert fp_b64_a["kind"] == fp_b64_b["kind"] == "private_key_pem_base64"
    assert fp_b64_a["decoded_sha256"] == hashlib.sha256(pem_a.encode("utf-8")).hexdigest()
    assert fp_b64_a["decoded_length"] == len(pem_a.encode("utf-8"))
    assert fp_b64_a["decoded_sha256"] != fp_b64_b["decoded_sha256"]
    assert fp_b64_a["length"] == 4096

    # 真入口：-ldflags 注入的长 PEM 同样按完整值出指纹，且零正文残留。
    for pem in (pem_a, pem_b):
        info = parse_go_buildinfo(_make_blob(f"build\t-ldflags=-X 'main.pem={pem}'\n"))
        assert info is not None and len(info.ldflags_x) == 1
        expected_sha = hashlib.sha256(pem.encode("utf-8")).hexdigest()
        assert info.ldflags_x[0]["kind"] == "private_key_pem"
        assert info.ldflags_x[0]["decoded_sha256"] == expected_sha
        serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
        assert "TAILSEGMENT" not in serialized and "QUJDREVGR0h" not in serialized


#: 只破坏展示截断点（4096 字符）之后的内容：前 4096 字符仍是可解码的合法 base64 前缀。
_TAIL_CORRUPTIONS = {
    "appended_illegal_chars": lambda b64: b64 + "!!",
    "length_not_multiple_of_4": lambda b64: b64[:-1],
    "illegal_char_in_middle": lambda b64: b64[:5000] + "!" + b64[5001:],
}


@pytest.mark.parametrize("corruption", sorted(_TAIL_CORRUPTIONS))
def test_long_base64_pem_with_undecodable_tail_omits_decoded_fingerprint(corruption: str) -> None:
    """长 base64 PEM 的完整值解不开时保留分类，但不给 decoded 指纹，也不回退为前缀解码的指纹。"""
    pem = _long_fake_pem("TAILSEGMENTAAAA")
    valid = base64.b64encode(pem.encode("utf-8")).decode("ascii")
    corrupted = _TAIL_CORRUPTIONS[corruption](valid)
    assert len(valid) > 5000 and corrupted[:4096] == valid[:4096] and corrupted != valid
    # 前提：展示截断前缀本身可解码，而完整值按严格 base64 解不开。
    prefix_decoded = base64.b64decode(corrupted[:4096], validate=True)
    with pytest.raises(binascii.Error):
        base64.b64decode(corrupted, validate=True)

    fp = fingerprint_embedded_secret("sdk.EmbeddedPrivateKeyB64", corrupted)
    assert fp["kind"] == "private_key_pem_base64"
    assert "decoded_sha256" not in fp and "decoded_length" not in fp
    assert hashlib.sha256(prefix_decoded).hexdigest() not in fp.values()
    assert fp["length"] == 4096
    assert fp["sha256"] == hashlib.sha256(corrupted[:4096].encode("ascii")).hexdigest()
    assert "value" not in fp

    # 同一密钥的合法长 base64 仍给出完整值指纹；两者的展示截断 sha256 相同，前缀级比对不受影响。
    fp_valid = fingerprint_embedded_secret("sdk.EmbeddedPrivateKeyB64", valid)
    assert fp_valid["kind"] == "private_key_pem_base64"
    assert fp_valid["decoded_sha256"] == hashlib.sha256(pem.encode("utf-8")).hexdigest()
    assert fp_valid["decoded_length"] == len(pem.encode("utf-8"))
    assert fp_valid["sha256"] == fp["sha256"]


@pytest.mark.parametrize("corruption", sorted(_TAIL_CORRUPTIONS))
def test_parse_long_base64_pem_with_undecodable_tail_has_no_decoded_fingerprint(
    corruption: str,
) -> None:
    """真入口：完整值解不开的长 base64 PEM 只留分类与展示截断指纹，返回对象零原文残留。"""
    pem = _long_fake_pem("TAILSEGMENTAAAA")
    corrupted = _TAIL_CORRUPTIONS[corruption](
        base64.b64encode(pem.encode("utf-8")).decode("ascii")
    )
    modinfo = (
        "path\tgobind/gobind\n"
        f'build\t-ldflags="-X example/sdk.EmbeddedPrivateKeyB64={corrupted}"\n'
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None and len(info.ldflags_x) == 1
    entry = info.ldflags_x[0]
    assert entry["var"] == "example/sdk.EmbeddedPrivateKeyB64"
    assert entry["kind"] == "private_key_pem_base64"
    assert "decoded_sha256" not in entry and "decoded_length" not in entry
    assert entry["length"] == 4096
    expected_sha = hashlib.sha256(corrupted[:4096].encode("ascii")).hexdigest()
    assert entry["sha256"] == expected_sha
    assert "value" not in entry
    assert info.build_settings["-ldflags"] == (
        f'"-X example/sdk.EmbeddedPrivateKeyB64=<redacted:{expected_sha[:12]}>"'
    )
    # 零原文残留：该 base64 文本任意 24 字符的连续片段都不出现在返回对象里。
    serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
    leaked = [
        start
        for start in range(len(corrupted) - 24 + 1)
        if corrupted[start : start + 24] in serialized
    ]
    assert leaked == []


#: PEM 正文里夹着形如 ``-X 变量=值`` 的记录前缀续行（一条变量名不敏感、一条按变量名敏感）。
_X_FLAG_BODY = "\n".join(
    (
        "BODYSEGPLAIN0001",
        "go\t-X main.v=BODYSEGVAL0003",
        "build\t-X main.apiToken=BODYSEGTOKEN0009",
        "BODYSEGTAIL0010",
    )
)


def _assert_no_x_flag_body_residue(info: GoBuildInfo) -> None:
    serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
    for marker in ("BODYSEG", "PRIVATE KEY"):
        assert marker not in serialized, f"PEM 区间内的文本残留：{marker}"


@pytest.mark.parametrize(
    ("prefix", "expected_entries"),
    [
        ("-X main.pem=", [("main.pem", "private_key_pem")]),
        ('"-X main.pem=', [("main.pem", "private_key_pem")]),
        # 开头单引号未闭合时 -X 的各种写法都不成立，本就没有 main.pem 条目；PEM 仍由占位符整体替换。
        ("-X 'main.pem=", []),
    ],
    ids=["no_outer_quote", "ldflags_double_quote_unclosed", "x_single_quote_unclosed"],
)
def test_x_flag_text_inside_unclosed_pem_is_not_parsed_as_separate_injection(
    prefix: str, expected_entries: list[tuple[str, str]]
) -> None:
    """没有 END、也没有收尾引号的 PEM：其后形如 ``-X 变量=值`` 的续行属于密钥材料，不是独立注入。"""
    unclosed = "-----BEGIN RSA PRIVATE KEY-----\n" + _X_FLAG_BODY
    modinfo = "path\tgobind/gobind\n" + f"build\t-ldflags={prefix}{unclosed}\n"
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    expected_sha = hashlib.sha256(unclosed.encode("utf-8")).hexdigest()
    assert [(entry["var"], entry["kind"]) for entry in info.ldflags_x] == expected_entries
    for entry in info.ldflags_x:
        assert entry["decoded_sha256"] == expected_sha
        assert "value" not in entry
    assert info.build_settings == {
        "-ldflags": f"{prefix}<redacted:pem-private-key:sha256={expected_sha}>"
    }
    _assert_no_x_flag_body_residue(info)


@pytest.mark.parametrize(
    ("prefix", "suffix"),
    [
        ("-X main.pem=", ""),
        ('"-X main.pem=', '"'),
        # 整体单引号闭合时整段值由一条 -X 匹配吃掉，正文里的 -X 文本本就不会被再次匹配。
        ("-X 'main.pem=", "'"),
    ],
    ids=["no_outer_quote", "ldflags_double_quoted", "x_single_quoted"],
)
def test_x_flag_text_inside_closed_pem_is_not_parsed_as_separate_injection(
    prefix: str, suffix: str
) -> None:
    """有 END 的完整 PEM：正文里形如 ``-X 变量=值`` 的续行同样不是独立注入。"""
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + _X_FLAG_BODY + "\n-----END RSA PRIVATE KEY-----"
    modinfo = "path\tgobind/gobind\n" + f"build\t-ldflags={prefix}{pem}{suffix}\n"
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    expected_sha = hashlib.sha256(pem.encode("utf-8")).hexdigest()
    assert [(entry["var"], entry["kind"]) for entry in info.ldflags_x] == [
        ("main.pem", "private_key_pem")
    ]
    assert info.ldflags_x[0]["decoded_sha256"] == expected_sha
    assert "value" not in info.ldflags_x[0]
    assert info.build_settings == {
        "-ldflags": f"{prefix}<redacted:pem-private-key:sha256={expected_sha}>{suffix}"
    }
    _assert_no_x_flag_body_residue(info)


def test_x_flags_after_closed_pem_are_still_parsed() -> None:
    """对照：闭合 PEM 之后的 -X 注入不在任何 PEM 区间内，照常解析并保留明文。"""
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "BODYSEGPLAIN0001\nBODYSEGTAIL0010\n"
        "-----END RSA PRIVATE KEY-----"
    )
    modinfo = (
        "path\tgobind/gobind\n"
        f"build\t-ldflags=-X 'main.pem={pem}' -X main.version=1.2.3"
        " -X main.apiHost=api.example.test\n"
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    expected_sha = hashlib.sha256(pem.encode("utf-8")).hexdigest()
    assert [(entry["var"], entry["kind"], entry.get("value")) for entry in info.ldflags_x] == [
        ("main.pem", "private_key_pem", None),
        ("main.version", "opaque", "1.2.3"),
        ("main.apiHost", "opaque", "api.example.test"),
    ]
    assert info.ldflags_x[0]["decoded_sha256"] == expected_sha
    assert info.build_settings == {
        "-ldflags": (
            f"-X 'main.pem=<redacted:pem-private-key:sha256={expected_sha}>'"
            " -X main.version=1.2.3 -X main.apiHost=api.example.test"
        )
    }
    _assert_no_x_flag_body_residue(info)


def test_x_flag_before_pem_in_same_setting_is_still_parsed() -> None:
    """对照：同一条设置里位于未闭合 PEM 之前的 -X 注入不受影响，PEM 正文零残留。"""
    unclosed = "-----BEGIN RSA PRIVATE KEY-----\nBODYSEGPLAIN0001\nBODYSEGTAIL0010"
    modinfo = (
        "path\tgobind/gobind\n"
        f"build\t-ldflags=-X main.version=1.2.3 -X 'main.pem={unclosed}\n"
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    expected_sha = hashlib.sha256(unclosed.encode("utf-8")).hexdigest()
    # 开头单引号未闭合的 main.pem 不构成 -X 匹配，没有对应条目；PEM 由占位符整体替换。
    assert [(entry["var"], entry["kind"], entry.get("value")) for entry in info.ldflags_x] == [
        ("main.version", "opaque", "1.2.3")
    ]
    assert info.build_settings == {
        "-ldflags": (
            "-X main.version=1.2.3 "
            f"-X 'main.pem=<redacted:pem-private-key:sha256={expected_sha}>"
        )
    }
    _assert_no_x_flag_body_residue(info)


_BS, _DQ, _SQ = chr(92), chr(34), chr(39)
_PEM_HDR = "-----BEGIN RSA PRIVATE KEY-----"
_PEM_B64_LINE = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
_RECORDS_AFTER_LDFLAGS = (
    "path\tgobind/gobind\n"
    "mod\t" "example.com/app\tv1.2.3\n"
    "dep\t" "example.com/dep\tv0.1.0\n"
    "build\tGOOS=android\n"
)


@pytest.mark.parametrize(
    ("before", "replaced", "after", "single_line", "expected_entries"),
    [
        (
            "-X " + _SQ + "main.hdr=",
            _PEM_HDR,
            _SQ + " -X main.version=1.2.3",
            True,
            [("main.hdr", "private_key_pem", None), ("main.version", "opaque", "1.2.3")],
        ),
        (
            "-X " + _SQ + "main.key=",
            _PEM_HDR + "\n" + _PEM_B64_LINE,
            _SQ + " -X main.version=1.2.3",
            False,
            [("main.key", "private_key_pem", None), ("main.version", "opaque", "1.2.3")],
        ),
        (
            _DQ + "-X " + _SQ + "main.key=",
            _PEM_HDR + _BS + "n" + _PEM_B64_LINE,
            _SQ + " -X main.version=1.2.3" + _DQ,
            True,
            [("main.key", "private_key_pem", None), ("main.version", "opaque", "1.2.3")],
        ),
        (
            _DQ + "-X " + _BS + _DQ + "main.key=",
            _PEM_HDR + _BS + "n" + _PEM_B64_LINE + _BS,
            _DQ + " -X main.version=1.2.3" + _DQ,
            True,
            [("main.version", "opaque", "1.2.3")],
        ),
        (
            _DQ + "-X main.hdr=",
            _PEM_HDR,
            _DQ,
            True,
            [("main.hdr", "private_key_pem", None)],
        ),
    ],
    ids=[
        "c1_single_quoted_header_only",
        "c2_single_quoted_truncated_multiline",
        "c4_go_quoted_one_line_truncated",
        "c6_go_quoted_escaped_inner_double_truncated",
        "c7_go_quoted_header_only",
    ],
)
def test_quoted_private_key_without_end_keeps_following_records(
    before: str,
    replaced: str,
    after: str,
    single_line: bool,
    expected_entries: list[tuple[str, str, str | None]],
) -> None:
    """带引号收尾、没有 END 的私钥头之后，path / mod / dep / 其余 build 记录与其余 -X 注入照常解析（与已提交版本逐字段一致）。"""
    ldflags = before + replaced + after
    assert ("\n" not in ldflags) is single_line
    modinfo = "build\t-ldflags=" + ldflags + "\n" + _RECORDS_AFTER_LDFLAGS
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    assert info.main_path == "gobind/gobind"
    assert info.main_module == "example.com/app v1.2.3"
    assert info.deps == ["example.com/dep v0.1.0"]
    assert set(info.build_settings) == {"-ldflags", "GOOS"}
    assert info.build_settings["GOOS"] == "android"
    expected_sha = hashlib.sha256(replaced.encode("utf-8")).hexdigest()
    assert info.build_settings["-ldflags"] == (
        f"{before}<redacted:pem-private-key:sha256={expected_sha}>{after}"
    )
    assert [
        (entry["var"], entry["kind"], entry.get("value")) for entry in info.ldflags_x
    ] == expected_entries
    serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
    assert "PRIVATE KEY" not in serialized
    assert "QUJDREVGR0h" not in serialized


def test_x_flag_starting_inside_private_key_span_is_not_parsed() -> None:
    """起点落在私钥区间内的 -X 文本不作为注入解析；引号之后的文本不属于私钥块，原样保留。"""
    unclosed = "-----BEGIN RSA PRIVATE KEY-----\nBODYSEGPLAIN0001\ngo\t-X BODYSEGVAR0002="
    modinfo = (
        "path\tgobind/gobind\n"
        + "build\t-ldflags=-X main.pem="
        + unclosed
        + '"tailvalue"\nAFTERQUOTE0010\n'
    )
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    expected_sha = hashlib.sha256(unclosed.encode("utf-8")).hexdigest()
    assert [(entry["var"], entry["kind"]) for entry in info.ldflags_x] == [
        ("main.pem", "private_key_pem")
    ]
    assert info.ldflags_x[0]["decoded_sha256"] == expected_sha
    assert "value" not in info.ldflags_x[0]
    assert info.build_settings == {
        "-ldflags": (
            f"-X main.pem=<redacted:pem-private-key:sha256={expected_sha}>"
            '"tailvalue"\nAFTERQUOTE0010'
        )
    }
    _assert_no_x_flag_body_residue(info)


@pytest.mark.parametrize(
    "pem",
    [
        (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "BODYSEGPLAIN0001\nBODYSEGTAIL0010\n"
            "-----END RSA PRIVATE KEY-----"
        ),
        "-----BEGIN RSA PRIVATE KEY-----\nBODYSEGPAD0001==\n-----END RSA PRIVATE KEY-----",
    ],
    ids=["without_padding", "with_base64_padding"],
)
@pytest.mark.parametrize("quote", ["'", '"'], ids=["single_quoted", "double_quoted"])
def test_private_key_on_variable_name_side_of_quoted_injection_is_redacted(
    quote: str, pem: str
) -> None:
    """整体引号包裹的 -X 里私钥块落在变量名一侧：变量名里的私钥块换成占位符，值按敏感变量处理；块内的 “=” 不参与切分。"""
    info = parse_go_buildinfo(_make_blob(f"build\t-ldflags=-X {quote}pre{pem}post=value{quote}\n"))
    assert info is not None
    pem_sha = hashlib.sha256(pem.encode("utf-8")).hexdigest()
    value_sha = hashlib.sha256("value".encode("utf-8")).hexdigest()
    assert len(info.ldflags_x) == 1
    entry = info.ldflags_x[0]
    assert entry["var"] == f"pre<redacted:pem-private-key:sha256={pem_sha}>post"
    assert entry["kind"] == "sensitive_by_name"
    assert "value" not in entry
    assert info.build_settings["-ldflags"] == (
        f"-X {quote}pre<redacted:pem-private-key:sha256={pem_sha}>post="
        f"<redacted:{value_sha[:12]}>{quote}"
    )
    _assert_no_x_flag_body_residue(info)


def test_equals_sign_inside_private_key_on_key_side_is_not_a_separator() -> None:
    """私钥块落在 build 设置键一侧时，块内的 “=” 不是键值分隔符。"""
    unclosed = "-----BEGIN RSA PRIVATE KEY-----\nBODYSEGPLAIN0001=BODYSEGTAIL0010"
    unclosed_sha = hashlib.sha256(unclosed.encode("utf-8")).hexdigest()
    key_side = parse_go_buildinfo(_make_blob(f"build\tCGOKEY{unclosed}\n"))
    assert key_side is not None
    assert key_side.build_settings == {
        f"CGOKEY<redacted:pem-private-key:sha256={unclosed_sha}>": ""
    }
    assert key_side.ldflags_x == []
    assert "BODYSEG" not in json.dumps(dataclasses.asdict(key_side), ensure_ascii=False)

    pem = "-----BEGIN RSA PRIVATE KEY-----\nQUJDRA==\n-----END RSA PRIVATE KEY-----"
    pem_sha = hashlib.sha256(pem.encode("utf-8")).hexdigest()
    key_only = parse_go_buildinfo(_make_blob(f"build\t{pem}\n"))
    assert key_only is not None
    assert key_only.build_settings == {f"<redacted:pem-private-key:sha256={pem_sha}>": ""}
    key_only_out = json.dumps(dataclasses.asdict(key_only), ensure_ascii=False)
    assert "PRIVATE KEY" not in key_only_out
    assert "QUJDRA" not in key_only_out

    value_side = parse_go_buildinfo(_make_blob(f"build\tCGO_CFLAGS={pem}\n"))
    assert value_side is not None
    assert value_side.build_settings == {
        "CGO_CFLAGS": f"<redacted:pem-private-key:sha256={pem_sha}>"
    }


def test_unquoted_value_with_prefix_before_private_key_is_fingerprinted() -> None:
    """无引号值里私钥头前带前缀：整段按私钥指纹化，不留头标记片段，其后的 -X 注入照常解析。"""
    pem = "-----BEGIN RSA PRIVATE KEY----- AAAA BBBB -----END RSA PRIVATE KEY-----"
    modinfo = f"build\t-ldflags=-X main.k=prefix{pem} -X main.version=1.2.3\n"
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    expected_sha = hashlib.sha256(("prefix" + pem).encode("utf-8")).hexdigest()
    assert [(entry["var"], entry["kind"], entry.get("value")) for entry in info.ldflags_x] == [
        ("main.k", "private_key_pem", None),
        ("main.version", "opaque", "1.2.3"),
    ]
    assert info.ldflags_x[0]["decoded_sha256"] == expected_sha
    assert info.build_settings == {
        "-ldflags": (
            f"-X main.k=<redacted:pem-private-key:sha256={expected_sha}> -X main.version=1.2.3"
        )
    }
    serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
    for token in ("-----BEGIN", "AAAA", "BBBB", "PRIVATE KEY"):
        assert token not in serialized


def test_private_key_after_long_unquoted_prefix_is_fingerprinted_over_the_full_value() -> None:
    """无引号值里私钥头之前有超过展示上限的长前缀：仍按私钥指纹化，指纹覆盖完整值。"""
    pem = "-----BEGIN RSA PRIVATE KEY----- AAAA BBBB -----END RSA PRIVATE KEY-----"
    value = "A" * 4096 + pem
    modinfo = f"build\t-ldflags=-X main.k={value} -X main.version=1.2.3\n"
    info = parse_go_buildinfo(_make_blob(modinfo))
    assert info is not None
    assert [(e["var"], e["kind"], e.get("value")) for e in info.ldflags_x] == [
        ("main.k", "private_key_pem", None),
        ("main.version", "opaque", "1.2.3"),
    ]
    expected_sha = hashlib.sha256(value.encode("utf-8")).hexdigest()
    assert info.ldflags_x[0]["decoded_length"] == len(value.encode("utf-8"))
    assert info.ldflags_x[0]["decoded_sha256"] == expected_sha
    assert info.build_settings == {
        "-ldflags": f"-X main.k=<redacted:pem-private-key:sha256={expected_sha}> -X main.version=1.2.3"
    }
    serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
    for token in ("-----BEGIN", "BBBB", "PRIVATE KEY", "A" * 64):
        assert token not in serialized


def test_private_key_outside_build_records_never_turns_body_lines_into_records() -> None:
    """dep 记录、被丢弃的续行、文本开头的私钥块未结束期间，以记录前缀开头的行不成为独立记录。"""
    in_dep_record = parse_go_buildinfo(_make_blob(
        "path\tgobind/gobind\n"
        "dep\t-----BEGIN RSA PRIVATE KEY-----\n"
        "build\tBODYSEGKEY0002=BODYSEGVAL0003\n"
        "dep\tBODYSEGDEP0004\tv0.0.4\n"
    ))
    assert in_dep_record is not None
    assert in_dep_record.build_settings == {}
    assert in_dep_record.main_path == "gobind/gobind"
    _assert_no_x_flag_body_residue(in_dep_record)

    on_dropped_line = parse_go_buildinfo(_make_blob(
        "path\tgobind/gobind\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "build\tBODYSEGKEY0002=BODYSEGVAL0003\n"
        "-----END RSA PRIVATE KEY-----\n"
        "build\tGOOS=linux\n"
    ))
    assert on_dropped_line is not None
    assert on_dropped_line.main_path == "gobind/gobind"
    assert on_dropped_line.build_settings == {"GOOS": "linux"}
    assert "BODYSEG" not in json.dumps(dataclasses.asdict(on_dropped_line), ensure_ascii=False)

    before_any_record = parse_go_buildinfo(_make_blob(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "build\tBODYSEGKEY0002=BODYSEGVAL0003\n"
        "-----END RSA PRIVATE KEY-----\n"
        "path\tgobind/gobind\n"
    ))
    assert before_any_record is not None
    assert before_any_record.main_path == "gobind/gobind"
    assert before_any_record.build_settings == {}
    assert "BODYSEG" not in json.dumps(dataclasses.asdict(before_any_record), ensure_ascii=False)


_GEN_SEPARATORS = (
    "\n", " ", "\t", "=", "==\n", "\ngo\t", "\nbuild\t", "\ndep\t", "\nmod\t", "\npath\t", "\n=>\t",
    " -X ", "\n-X=", " -X main.v=",
)
#: (记录标签, BEGIN 之前的文本, 块之后可选的收尾引号)
_GEN_CONTEXTS = (
    ("build\t", "-ldflags=-X main.pem=", ""),
    ("build\t", "-ldflags=-X 'main.pem=", "'"),
    ("build\t", '-ldflags="-X main.pem=', '"'),
    ("build\t", '-ldflags=-X "main.pem=', '"'),
    ("build\t", "-ldflags=-X main.a=1 -X main.pem=", ""),
    ("build\t", "CGO_CFLAGS=", ""),
    ("build\t", "", ""),
    ("dep\t", "", ""),
    ("mod\t", "", ""),
    ("path\t", "", ""),
    ("=>\t", "", ""),
)


def _generated_modinfo(seed: int) -> str:
    rng = random.Random(seed)
    tag, before, closer = rng.choice(_GEN_CONTEXTS)
    body = "".join(
        f"BODYSEG{seed:04d}N{i}" + rng.choice(_GEN_SEPARATORS) for i in range(rng.randint(1, 6))
    )
    block = "-----BEGIN RSA PRIVATE KEY-----\n" + body
    if rng.random() < 0.5:
        block += "\n-----END RSA PRIVATE KEY-----"
    if rng.random() < 0.5:
        block += closer
    return "dep\texample.test/first\tv1.0.0\n" + tag + before + block + "\n"


def test_no_private_key_body_residue_across_generated_layouts() -> None:
    """批量布局（记录标签 × BEGIN 前文本 × 块内分隔 × 闭合与否 × 有无收尾引号）：任何输出字段都不带出块内文本。"""
    for seed in range(600):
        modinfo = _generated_modinfo(seed)
        context = f"seed={seed} modinfo={modinfo!r}"
        info = parse_go_buildinfo(_make_blob(modinfo))
        assert info is not None, context
        assert info.deps[:1] == ["example.test/first v1.0.0"], context
        serialized = json.dumps(dataclasses.asdict(info), ensure_ascii=False)
        assert "BODYSEG" not in serialized, context
        assert "PRIVATE KEY" not in serialized, context
