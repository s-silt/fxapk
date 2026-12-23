"""PB-2e：``fxapk/dynamic/merge.py`` 门面瘦身。在基准提交上运行可重现同一份改动：

    python tools/codemods/pb_2e_merge.py

留在门面：钉死函数 ``_build_runtime_leads`` 与 ``_quarantine_leads``、``META_WRITE_*`` 声明、模块缓存及其加载函数
（``_DB_CARVE_RULES_CACHE`` / ``_load_db_carve_rules``、``_BANK_PACKAGES_CACHE`` / ``_load_bank_packages``：
global 改写与 ``is not None`` 收窄须在同一模块）、运行时输入读取与各 ``merge_runtime_*``
主入口之外未列入拆分的各段、明文 URL / 路径正则（门面须保留 ``re`` 导入，模块级 ``re.compile`` 不能经门面取），
``merge_and_rerender`` 编排，以及读写 ``report.meta`` 的函数（``decrypt_runtime_messages``、
``merge_runtime_sessions``、``_recipe_brief``、``merge_runtime_databases``、``resolve_dead_drop_c2``、
``merge_ebpf_events``、``_validate_ebpf_report_binding``、``_prior_ebpf_sticky``）：META_WRITE_OWNER 与
meta 孤儿基线按源文件路径核对产生 / 消费方（tests/contracts），拆出模块只放不碰 meta 的辅助函数。
拆出模块运行期经门面取属性。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "codemods"))

from _phase_b_split import SplitPlan, run, write  # noqa: E402

#: 对 ``fxapk.dynamic.merge`` 打桩或经它取用的名字（按 AST 在 tests/、fxapk/、plugins/ 中收集），
#: 以及测试里与顶层名相同的字符串常量。
PATCHED = frozenset({
    "_RUNTIME_MERGE_STEPS", "_load_events_field", "_merge_and_rerender", "merge_and_rerender", "read_runtime_input",
    "META_CATEGORY_PENDING", "META_WRITE_CATEGORIES", "META_WRITE_KEYS", "META_WRITE_OWNER", "_build_runtime_leads",
    "_quarantine_leads", "merge_runtime_credentials", "merge_runtime_traces",
    # 门面 _prior_ebpf_sticky 与拆出的 _carry_ebpf_sticky 共用的排名表：同一个全局，统一经门面读。
    "_EBPF_STICKY_RANK",
    # 测试经门面取用的导入。
    "json",
    # 原计划要求保留全量符号门面：门面不再自用的导入也保留为属性。
    "bind_event", "host_from_url",
})

TARGETS = {
    "_merge_envelopes": (
        "运行时信封解密：消息 / 加密事件读取、候选配方解密、配方摘要入 meta 前的合并与明文端点提取（自 ``fxapk.dynamic.merge`` 拆出）。",
        (
            "_load_runtime_messages",
            "_decrypt_with_candidates", "_load_events_field", "_load_crypto_events",
            "_merge_recipe_meta", "_endpoints_from_plaintext",
        ),
    ),
    "_merge_dead_drop": (
        "Dead-Drop 二级 C2：命令域名回包里新域名的识别、二级 C2 标注与优先级（自 ``fxapk.dynamic.merge`` 拆出）。",
        (
            "_DEAD_DROP_SECONDARY_NOTE", "_DEAD_DROP_COMMAND_NOTE", "_DEAD_DROP_TIMING_NOTE",
            "_new_domains_in_response", "_unique_secondaries", "_mark_secondary_c2_leads", "_note_command_domains",
            "_prioritize_secondary_c2", "_WALK_JSON_STRINGS_MAX_DEPTH", "_walk_json_strings", "_host_of_url",
        ),
    ),
    "_merge_databases": (
        "落地数据库：明文 SQLite 可信路径校验、按规则抽取、受害数据与降级线索（自 ``fxapk.dynamic.merge`` 拆出）。",
        (
            "_VICTIM_DATA_COMPLIANCE_NOTE", "_VICTIM_DATA_TIMING_NOTE", "_VICTIM_DATA_MANUAL_PLAYBOOK",
            "_FALLBACK_CARVE_TABLES", "_FALLBACK_CARVE_COLUMNS", "_DB_SYSTEM_TABLES", "_DB_MAX_TABLES", "_DB_MAX_ROWS",
            "_DB_MAX_VALUES_PER_COL", "_DB_VALUE_MAX", "_DB_PHONE_RE", "_is_carve_table",
            "_is_carve_column", "_mask_db_value", "_path_log_tag", "_sha256_of_file", "_trusted_plain_db_path",
            "_carve_plain_db", "_sql_quote_ident", "_carve_table", "_add_victim_data_leads",
            "_db_where_to_request", "_PRIMARY_USER_DB_PATH_RE", "_PREFIXED_LOCAL_DB_RE", "_is_plain_sqlite_event",
            "_add_db_plain_unpulled_lead", "_add_db_degraded_lead",
        ),
    ),
    "_merge_ebpf": (
        "eBPF 事件：与 pcap 的互证与 sticky 标记延续（自 ``fxapk.dynamic.merge`` 拆出）。",
        (
            "_correlate_ebpf_with_pcap",
            "_carry_ebpf_sticky",
        ),
    ),
}

_ALLOW = "  # leak-scan: allow 原样搬迁的运行时输出文本"

# 搬到新文件后成为新增行，被 leak-scan --strict 拦下的语境词：注释与文档串只改措辞；
# 运行时输出文本保持原样，只加行内放行注释（改字面会改变报告内容）。
TEXT_EDITS = {
    "fxapk.dynamic._merge_databases": (
        ("（横切硬要求：含受害人高敏个人信息，按办案合规留存处置）。",  # leak-scan: allow 引用待替换的原文
         "（横切硬要求：含高敏个人信息，按合规要求留存处置）。"),
        ("（IM 账号/手机号/订单/商户号/话术），已脱敏截断；\"\n",
         "（IM 账号/手机号/订单/商户号/话术），已脱敏截断；\"" + _ALLOW + "\n"),
        ("按办案合规要求留存处置，不得外泄全文。\"\n",  # leak-scan: allow 引用待替换的原文
         "按办案合规要求留存处置，不得外泄全文。\"" + _ALLOW + "\n"),  # leak-scan: allow 引用待替换的原文
        ("（受害人/上下线身份核实）。\"\n",  # leak-scan: allow 引用待替换的原文
         "（受害人/上下线身份核实）。\"" + _ALLOW + "\n"),  # leak-scan: allow 引用待替换的原文
        ("（受害人/对接人物证）。\"\n",  # leak-scan: allow 引用待替换的原文
         "（受害人/对接人物证）。\"" + _ALLOW + "\n"),  # leak-scan: allow 引用待替换的原文
    ),
}

PLAN = SplitPlan(
    facade_path=ROOT / "fxapk" / "dynamic" / "merge.py",
    facade_module="fxapk.dynamic.merge",
    targets=TARGETS,
    patched=PATCHED,
    text_edits=TEXT_EDITS,
)

if __name__ == "__main__":
    for path in write(PLAN, run(PLAN)):
        print(path.relative_to(ROOT).as_posix())
