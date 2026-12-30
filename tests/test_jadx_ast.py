"""可选 tree-sitter AST 结构后端：回退、provenance 与（安装时）声明提取。"""

from __future__ import annotations

import hashlib
import importlib.metadata

import pytest

from fxapk.core import jadx_ast
from fxapk.core.jadx_index import (
    CacheUnavailable,
    DexLineage,
    DexRole,
    IndexBuildState,
    JadxIndexError,
    JadxIndexManifest,
    JadxIndexStore,
    Limits,
    REASON_UNSUPPORTED_STRUCTURE_BACKEND,
    ShardScanResult,
    build_key_material,
    derive_index_key,
    scan_java_sources,
)

_SOURCE = """package com.example;

public class Outer {
    @Deprecated
    public void run(@Ann(from = 0) int x, String y) {
        helper("lit");
    }

    private void helper(String s) {
        System.out.println(s);
    }

    static class Inner {
        Inner() {
            Object o = new Runnable() {
                public void run() {
                    go();
                }
            };
        }
    }
}
"""


def _lineage() -> DexLineage:
    digest = "sha256:" + hashlib.sha256(b"dex").hexdigest()
    return DexLineage(role=DexRole.APK_DEX, ordinal=0, source_label="classes.dex", digest=digest)


@pytest.fixture
def java_root(tmp_path):
    target = tmp_path / "sources" / "com" / "example"
    target.mkdir(parents=True)
    (target / "Outer.java").write_text(_SOURCE, encoding="utf-8")
    return tmp_path / "sources"


@pytest.fixture
def fresh_backend():
    jadx_ast._load.cache_clear()
    yield
    jadx_ast._load.cache_clear()


def _methods(result):
    return {
        (str(c["name"]), str(m["name"]), m["arity"])
        for c in result.structure
        for m in c["methods"]  # type: ignore[union-attr]
    }


def test_default_backend_is_regex(java_root) -> None:
    result = scan_java_sources(java_root, [], lineage=_lineage(), limits=Limits())
    assert result.structure_backend == "regex"
    assert result.structure_backend_reason == ""


def test_invalid_backend_rejected(java_root) -> None:
    with pytest.raises(JadxIndexError):
        scan_java_sources(
            java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="ast"
        )


def test_missing_dependency_falls_back_to_regex(java_root, monkeypatch, fresh_backend) -> None:
    def missing(dist: str) -> str:
        raise importlib.metadata.PackageNotFoundError(dist)

    monkeypatch.setattr(jadx_ast.importlib.metadata, "version", missing)
    baseline = scan_java_sources(java_root, [], lineage=_lineage(), limits=Limits())
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "regex_fallback"
    assert result.structure_backend_reason == "missing:tree-sitter"
    assert result.structure == baseline.structure
    assert result.coverage == baseline.coverage


def test_unsupported_version_falls_back(java_root, monkeypatch, fresh_backend) -> None:
    monkeypatch.setattr(jadx_ast.importlib.metadata, "version", lambda dist: "99.0")
    assert jadx_ast.backend_status().reason == "unsupported:tree-sitter"
    assert jadx_ast.parse_java_source(
        b"class A {}",
        max_types=1,
        max_methods_per_type=1,
        max_methods_total=1,
        max_calls_per_method=1,
        max_calls_total=1,
        max_identifier_len=64,
        max_evidence=1,
    ) is None
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "regex_fallback"


@pytest.mark.parametrize("dist, version", [("tree-sitter", "0.27.1"), ("tree-sitter-java", "0.24.0")])
def test_next_unverified_release_falls_back(java_root, monkeypatch, fresh_backend, dist, version) -> None:
    versions = {"tree-sitter": "0.27.0", "tree-sitter-java": "0.23.5", dist: version}
    monkeypatch.setattr(jadx_ast.importlib.metadata, "version", versions.__getitem__)
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "regex_fallback"
    assert result.structure_backend_reason == f"unsupported:{dist}"


def test_broken_binding_reports_load_failure(java_root, monkeypatch, fresh_backend) -> None:
    versions = {"tree-sitter": "0.27.0", "tree-sitter-java": "0.23.5"}
    monkeypatch.setattr(jadx_ast.importlib.metadata, "version", versions.__getitem__)
    original = importlib.import_module

    def load(name: str, package: str | None = None):
        if name == "tree_sitter":
            raise OSError("missing shared library")
        return original(name, package)

    monkeypatch.setattr(jadx_ast.importlib, "import_module", load)
    baseline = scan_java_sources(java_root, [], lineage=_lineage(), limits=Limits())
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "regex_fallback"
    assert result.structure_backend_reason == "load_failed:OSError"
    assert result.structure == baseline.structure


def _require_backend() -> None:
    for dist in ("tree-sitter", "tree-sitter-java"):
        try:
            importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            pytest.skip(f"optional dependency missing: {dist}")
    status = jadx_ast.backend_status()
    assert status.available, status


def test_ast_backend_declarations(java_root, fresh_backend) -> None:
    _require_backend()
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "tree_sitter"
    # 带参数注解的形参（正则路径的已知盲区）被识别；匿名类方法不算成员。
    assert _methods(result) == {
        ("com.example.Outer", "run", 2),
        ("com.example.Outer", "helper", 1),
        ("com.example.Outer$Inner", "<init>", 0),
    }
    outer = next(c for c in result.structure if c["name"] == "com.example.Outer")
    run = next(m for m in outer["methods"] if m["name"] == "run")  # type: ignore[union-attr]
    assert run["start_line"] == 5
    assert [c["callee"] for c in run["calls"]] == ["helper"]


def test_ast_utf8_overload_coordinates(java_root, fresh_backend) -> None:
    _require_backend()
    source = """package com.example;
class Outer {
    String label = "中文☕";
    void add(String s) { use("多字节"); }
    void add(int n) {
        use(n);
    }
    static class Inner {
        Inner() { emit("行"); }
    }
}
"""
    (java_root / "com" / "example" / "Outer.java").write_text(source, encoding="utf-8")
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "tree_sitter"
    assert len(result.structure) == 2
    assert sorted(
        (cls["name"], method["name"], method["arity"], method["start_line"], method["end_line"],
         [(call["callee"], call["line"]) for call in method["calls"]])
        for cls in result.structure
        for method in cls["methods"]
    ) == [
        ("com.example.Outer", "add", 1, 4, 4, [("use", 4)]),
        ("com.example.Outer", "add", 1, 5, 7, [("use", 6)]),
        ("com.example.Outer$Inner", "<init>", 0, 9, 9, [("emit", 9)]),
    ]


def test_ast_node_budget_preserves_regex_structure(java_root, monkeypatch, fresh_backend) -> None:
    _require_backend()
    baseline = scan_java_sources(java_root, [], lineage=_lineage(), limits=Limits())
    monkeypatch.setattr(jadx_ast, "_NODES_PER_BYTE", 0)
    monkeypatch.setattr(jadx_ast, "_NODE_BUDGET_FLOOR", 1)
    result = scan_java_sources(
        java_root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "tree_sitter_partial_fallback"
    assert result.structure_backend_reason.endswith("fallback_files=1")
    assert result.structure == baseline.structure


def test_ast_evidence_is_raw_and_bounded(fresh_backend) -> None:
    _require_backend()
    parsed = jadx_ast.parse_java_source(
        b'class A { void f() { g("a\\n" + "b"); h.k(); } }',
        max_types=4,
        max_methods_per_type=4,
        max_methods_total=16,
        max_calls_per_method=8,
        max_calls_total=32,
        max_identifier_len=64,
        max_evidence=2,
    )
    assert parsed is not None
    assert [s.raw for s in parsed.strings] == ['"a\\n"', '"b"']
    assert [(i.name, i.qualified) for i in parsed.invocations] == [("g", False), ("k", True)]
    assert [(c.callee, c.qualifier, c.scope) for c in parsed.types[0].methods[0].calls] == [
        ("g", "", "method"),
        ("k", "h", "method"),
    ]
    assert parsed.evidence_limited is False
    capped = jadx_ast.parse_java_source(
        b'class A { void f() { g("a", "b", "c"); } }',
        max_types=4,
        max_methods_per_type=4,
        max_methods_total=16,
        max_calls_per_method=8,
        max_calls_total=32,
        max_identifier_len=64,
        max_evidence=2,
    )
    assert capped is not None and capped.evidence_limited
    assert not capped.declarations_limited


def test_syntax_error_file_falls_back_per_file(tmp_path, fresh_backend) -> None:
    _require_backend()
    root = tmp_path / "src"
    root.mkdir()
    (root / "Broken.java").write_text("class Broken { void f() { if ( } }\n", encoding="utf-8")
    (root / "Outer.java").write_text(_SOURCE, encoding="utf-8")
    result = scan_java_sources(
        root, [], lineage=_lineage(), limits=Limits(), structure_backend="tree_sitter"
    )
    assert result.structure_backend == "tree_sitter_partial_fallback"
    assert result.structure_backend_reason.endswith("fallback_files=1")
    assert ("com.example.Outer", "run", 2) in _methods(result)


def test_v1_cache_rejects_ast_derived_scans(tmp_path) -> None:
    lineage = _lineage()
    jadx_version = "1.5.0"
    options_digest = "sha256:" + "0" * 64
    manifest = JadxIndexManifest(
        index_key=derive_index_key((lineage,), jadx_version, options_digest),
        key_material=build_key_material((lineage,), jadx_version, options_digest),
        dex_lineage=(lineage,),
        jadx_version=jadx_version,
        options_digest=options_digest,
    )
    store = JadxIndexStore(tmp_path / "cache")
    src = tmp_path / "src"
    src.mkdir()

    def _stub_scan(backend: str) -> ShardScanResult:
        return ShardScanResult(
            lineage=lineage,
            files=(),
            postings=(),
            coverage="complete",
            files_total=0,
            scanned=0,
            read_failed=0,
            truncated=0,
            bytes_scanned=0,
            scan_limit_hit=False,
            structure_backend=backend,
        )

    built = store.build_index(src, manifest, scan=_stub_scan("regex_fallback"))
    assert not isinstance(built, CacheUnavailable)
    assert built.state is IndexBuildState.BUILT

    for backend in ("tree_sitter", "tree_sitter_partial_fallback"):
        rejected = store.build_index(src, manifest, scan=_stub_scan(backend))
        assert rejected == CacheUnavailable(REASON_UNSUPPORTED_STRUCTURE_BACKEND, backend)
