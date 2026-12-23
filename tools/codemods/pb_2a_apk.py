"""PB-2a：``fxapk/core/apk.py`` 门面瘦身。在基准提交上运行可重现同一份改动：

    python tools/codemods/pb_2a_apk.py

留在门面：``ApkContext``、``load_apk`` / ``load_sample`` / ``_load_with_limits`` / ``_load_apk_inprocess``、
``ApkParseError``、全部数值上限 / 阈值常量与模块状态（``_MAX_DECOMPRESSED_FILE_BYTES``、``_SPLIT_*``、
``_PINNED_CHUNK_BYTES``、``_HIDDENAPI_UNKNOWN_FLAG_EVENTS`` 等，拆出模块运行期经门面读取）、
``_silence_androguard_logging`` 与 ``ApkContext`` 的小工具函数。AXML 文件格式常量随解析代码搬走。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "codemods"))

from _phase_b_split import SplitPlan, run, write  # noqa: E402

#: 测试 / 插件 / 仓内代码对 ``fxapk.core.apk`` 打桩或经它取用的名字（monkeypatch.setattr、mock.patch
#: 字符串、属性赋值，以及 ``apk.proctree.run_owned`` 这类经门面取模块再打桩的写法；按 AST 在 tests/、
#: fxapk/、plugins/ 中收集）。
PATCHED = frozenset({
    "_AXML_NSMAP_PATCHED", "_DEX_SINGLE_LIMIT_BYTES", "_DEX_TOTAL_LIMIT_BYTES", "_HIDDENAPI_FLAGS_RELAXED",
    "_INFLATE_CHUNK_BYTES", "_MAX_DECOMPRESSED_FILE_BYTES", "_MAX_MANIFEST_XML_BYTES", "_MAX_TOTAL_CACHE_BYTES",
    "_OTHER_TOTAL_LIMIT_BYTES", "_SPLIT_COUNT_LIMIT", "_anchored_split_dirs_supported", "_axml_package_from_bytes",
    "_bounded_extract_file_based_on_header_info", "_build_streaming_apk", "_install_bounded_zip_extract_shim",
    "_load_apk_inprocess", "_open_shared_readonly", "_open_split_directory", "_read_central_directory",
    "_split_manifest", "_verified_split_signer", "hiddenapi_relax_report", "load_apk", "os", "proctree",
    # 参数化用例按变量名打桩（monkeypatch.setattr(apk, limit, 1)）的 split 上限。
    "_SPLIT_APK_BYTES", "_SPLIT_TOTAL_BYTES", "_SPLIT_MANIFEST_BYTES", "_SPLIT_AXML_WORK",
})

TARGETS = {
    "_apk_manifest": (
        "AndroidManifest 包名判定、AXML 流式读取与 androguard nsmap 净化（自 ``fxapk.core.apk`` 拆出）。",
        (
            "_PKG_RE", "_looks_like_package", "_parse_aapt_package",
            "_AXML_TYPE", "_RES_STRING_POOL", "_RES_XML_START_ELEMENT", "_UTF8_FLAG",
            "_read_axml_member", "_axml_package_from_bytes", "_decide_manifest_package",
            "_NCNAME_RE", "_uri_lxml_ok", "_sanitize_nsmap", "_install_axml_nsmap_shim",
            "_StreamedAXMLAdapter", "_manifest_stream_candidates",
        ),
    ),
    "_apk_streaming": (
        "固定流读取、分块哈希与有界解压（自 ``fxapk.core.apk`` 拆出；上限常量运行期经门面读取）。",
        (
            "ZipEntryTooLargeError", "_AnalyzerResourceBudget", "_analyzer_file_read_scope",
            "_active_resource_budget", "_MemberReadCap", "_read_member_bounded", "_DecodingWork",
            "_measure_other_decoding", "_bounded_extract_file_based_on_header_info",
            "_install_bounded_zip_extract_shim", "ApkInputChangedError", "_read_exact_fd", "_read_stream_exact_up_to", "_open_shared_readonly",
            "_close_file_quietly", "_hash_pinned_stream_with_chunks", "_sha256_pinned_stream",
            "_build_streaming_apk",
        ),
    ),
    "_apk_dex": (
        "DEX 加载、字符串反混淆合并、hiddenapi 标志放行与 DEX / 压缩炸弹预算（自 ``fxapk.core.apk`` 拆出）。",
        (
            "_relax_hiddenapi_flags", "hiddenapi_flags_snapshot",
            "hiddenapi_relax_report", "_DetachedStringItem", "_DetachedStringSeq", "_DetachedDexSource",
            "_run_dex_string_deobf", "_attach_deobf", "_merge_deobf_records", "_detach_dex_object",
            "_iter_dex_strings", "_load_extra_dex", "build_extra_dex_report",
            "_EAGERLY_DECOMPRESSED_RE", "_ANDROGUARD_DEX_NAME_RE", "_is_dex_entry_name",
            "_read_central_directory", "_reject_if_dex_budget_exceeded", "_reject_if_zip_bomb",
        ),
    ),
    "_apk_split": (
        "Split APK（.apks / 目录）载入：成员枚举、签名者核验与清单身份比对（自 ``fxapk.core.apk`` 拆出）。",
        (
            "_SPLIT_PREFIX", "_ANDROID_NS",
            "_split_input", "_anchored_split_dirs_supported", "_open_split_directory", "_split_payloads",
            "_verified_split_signer", "_require_unrotated_v3", "_VerifiedSplit", "_AXML_ABSENT", "_preflight_split_manifest", "_split_identity_attributes",
            "_split_manifest", "_split_static_manifest", "_load_split_bundle",
        ),
    ),
}

#: 搬迁后“本文件”指代失效的注释与文档措辞。
_ANDROGUARD_ONLY_HERE = "androguard 的 import 只允许出现在本文件。"
_ANDROGUARD_HERE_OR_SPLIT = "androguard 的 import 只允许出现在 ``fxapk/core/apk.py`` 与同目录的 ``_apk_*.py``。"
TEXT_EDITS = {
    "fxapk.core.apk": (
        (f"★ 接口契约：{_ANDROGUARD_ONLY_HERE}",
         "★ 接口契约：androguard 的 import 只允许出现在本文件与同目录的 ``_apk_*.py`` 私有模块。"),
        (f"    # {_ANDROGUARD_ONLY_HERE}", "    # androguard 的 import 只允许出现在 apk.py 与同目录的 _apk_*.py。"),
    ),
    "fxapk.core._apk_dex": ((f"    - {_ANDROGUARD_ONLY_HERE}", f"    - {_ANDROGUARD_HERE_OR_SPLIT}"),),
    "fxapk.core._apk_manifest": ((f"    {_ANDROGUARD_ONLY_HERE}", f"    {_ANDROGUARD_HERE_OR_SPLIT}"),),
}

PLAN = SplitPlan(
    facade_path=ROOT / "fxapk" / "core" / "apk.py",
    facade_module="fxapk.core.apk",
    targets=TARGETS,
    patched=PATCHED,
    text_edits=TEXT_EDITS,
)

if __name__ == "__main__":
    for path in write(PLAN, run(PLAN)):
        print(path.relative_to(ROOT).as_posix())
