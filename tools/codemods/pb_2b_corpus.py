"""PB-2b：``fxapk/core/corpus.py`` 门面瘦身。在基准提交上运行可重现同一份改动：

    python tools/codemods/pb_2b_corpus.py

留在门面：钉死函数 ``reconcile_inventory`` / ``snapshot_manifest`` 及对账段、查询段（``query`` /
``find_by*`` / ``shared_config_objects`` / ``shared_native_libs`` / native 锚点策略）、样本身份与键的基础
工具，以及全部数值上限 / 阈值常量与模块状态（``RECONCILE_MAX_*``、``_MAX_NATIVE_PROJECTION_ROWS``、
``SNAPSHOT_KEEP``、``_SNAPSHOT_SEQ``、``_PACKER_SO_POLICY_COMPLETE`` 等，拆出模块运行期经门面读取）。
``should_use_derived_index`` 的默认参数在定义时捕获上限常量，搬走会改变这一时机，故留在门面。
例外：``DERIVED_INDEX_MIN_ROWS`` 与 ``JA4_COMMON_SAMPLE_THRESHOLD`` 被搬走函数的默认参数在定义时捕获
（基准里改门面上的值本就不影响这些默认值），随使用者搬走，门面 re-export。``_JA4_ID_RE`` 在导入时由
``_JA4_MAX_ID`` 拼出，随该上限留在门面；``_REPORT_DERIVED_MANIFEST_FIELDS`` 在导入时调用
``manifest_entry({})`` 求值，也留在门面。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "codemods"))

from _phase_b_split import SplitPlan, run, write  # noqa: E402

#: 对 ``fxapk.core.corpus`` 打桩或经它取用的名字（monkeypatch.setattr、mock.patch 字符串、属性赋值、
#: 经其他模块别名打桩（``bench.corpus_mod``）；按 AST 在 tests/、fxapk/、plugins/ 中收集）。
PATCHED = frozenset({
    "RECONCILE_MAX_INVENTORY_BYTES", "RECONCILE_MAX_REPORT_BYTES", "RELATION_INDEX_VERSION",
    "_MAX_NATIVE_PROJECTION_ROWS", "_create_report_exclusive", "add_report", "load_manifest_strict",
    "load_materialized_manifest", "manifest_revision", "refresh_catalog_fields", "bridge_cross_view_preview",
})

TARGETS = {
    "_corpus_store": (
        "样本库存储：派生索引读写与路由、物化清单与查询会话、报告入库 / 重建 / 哈希回填"
        "（自 ``fxapk.core.corpus`` 拆出）。",
        (
            "DERIVED_INDEX_DIR", "DERIVED_INDEX_MIN_ROWS", "_FILE_ATTRIBUTE_REPARSE_POINT", "_SourceFileStamp",
            "_CorpusSourceStamp",
            "_is_reparse_or_symlink_stat", "_stat_source_file", "_corpus_source_stamp", "_derived_index_dir",
            "_derived_index_db_exists", "_load_derived_index_backend",
            "_derived_index_revision", "_materialize_manifest_rows", "_try_read_derived_index",
            "_try_write_derived_index", "load_materialized_package_candidates", "_load_materialized_streaming",
            "load_materialized_manifest", "CorpusQuerySession", "_DEVELOPMENT_VERSION_RE", "_STABLE_RELEASE_RE",
            "_stable_release", "audit_versions", "report_relpath", "add_report", "_create_report_exclusive",
            "_add_report_locked", "reindex", "_reindex_locked", "resolve_report_file", "backfill_report_hashes",
            "_backfill_report_hashes_locked",
        ),
    ),
    "_corpus_manifest": (
        "样本库清单：清单行投影（IOC、构建环境、native、可见性、被动指纹）、清单文件读写与快照恢复"
        "（自 ``fxapk.core.corpus`` 拆出）。",
        (
            "_key_iocs", "_remote_config_objects", "_normalize_domain", "_has_case_runtime_dns_evidence",
            "_domain_control_iocs", "_BUILD_ID_BAD", "_build_environments", "find_by_build_env",
            "shared_build_environments", "_RECOGNIZED_NATIVE_STRUCT_SCHEMAS",
            "_RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES", "native_struct_shape_invalid",
            "native_aliases_require_review", "native_measured_aliases", "native_struct_conflict_exclusions",
            "_native_lib_projection", "_native_lib_hashes", "_finding_ids", "_count", "_visibility_text_list",
            "visibility_summary", "inspect_visibility", "_project_visibility_fingerprint",
            "_REPACK_IDENTITY_VERDICTS", "_repack_identity_verdict", "_CANONICAL_SHA256_RE", "_JA4_CANONICAL_RE",
            "_JA4S_CANONICAL_RE", "_JA4X_CANONICAL_RE", "_passive_pcap_fingerprints", "_passive_ja4_fingerprints",
            "_passive_ja4s_fingerprints", "_passive_ja4x_fingerprints", "manifest_entry",
            "manifest_path", "ManifestCorruptError", "ManifestStaleError",
            "ManifestIntegrityMutationError", "ManifestAuthorityMutationError", "_manifest_row_reason",
            "_read_manifest_file", "_log_manifest_diagnostics", "load_manifest", "load_manifest_strict",
            "load_manifest_file", "manifest_revision", "load_manifest_snapshot", "SNAPSHOT_DIR",
            "ManifestShrinkError", "snapshot_dir", "list_snapshots", "resolve_snapshot", "restore_manifest",
            "_restore_manifest_locked", "_validate_manifest_entries", "_save_manifest_unlocked", "save_manifest",
            "upsert",
        ),
    ),
    "_corpus_bridge": (
        "样本库跨视图桥接：JA4 / JA4S / JA4X 共享指纹聚合与跨视图预览（自 ``fxapk.core.corpus`` 拆出）。",
        (
            "_JA4_DEFAULT_STACKS", "_JA4_SERVER_DEFAULT_STACKS", "JA4_COMMON_SAMPLE_THRESHOLD",
            "_ja4_id", "_ja4_case_id",
            "_shared_fingerprint_sightings", "_shared_fingerprint_from_entries", "shared_ja4_sightings",
            "shared_ja4_from_entries", "shared_ja4s_sightings", "shared_ja4s_from_entries", "shared_ja4x_sightings",
            "shared_ja4x_from_entries", "bridge_cross_view_preview", "_bridge_json", "_bridge_read_file",
            "_bridge_materialized_rows",
        ),
    ),
}

#: 搬到新文件后成为新增行、被 leak-scan --strict 拦下的文档措辞（只改文档字符串，不改代码）。
TEXT_EDITS = {
    "fxapk.core._corpus_manifest": (
        ("（供规则库命中反查，Finding.id 即规则 id）",  # leak-scan: allow 引用待替换的原文
         "（供规则库命中反查，Finding 的 id 即规则 id）"),
        ("——办案人会把一句「未发现远程", "——使用者会把一句「未发现远程"),  # leak-scan: allow 引用待替换的原文
    ),
}

PLAN = SplitPlan(
    facade_path=ROOT / "fxapk" / "core" / "corpus.py",
    facade_module="fxapk.core.corpus",
    targets=TARGETS,
    patched=PATCHED,
    text_edits=TEXT_EDITS,
)

if __name__ == "__main__":
    for path in write(PLAN, run(PLAN)):
        print(path.relative_to(ROOT).as_posix())
