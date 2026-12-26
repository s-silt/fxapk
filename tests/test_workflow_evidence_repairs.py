from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core.batch_enrich import Target
from fxapk.core.closure.layers import _hosting_layer, _request_layer
from fxapk.core.enrichment_coverage import build_coverage
from fxapk.core.response_evidence import capture_responses
from fxapk.enrichers._http import _cap_body


def test_network_label_and_banner_do_not_establish_hosting() -> None:
    rows = [["https://api.example.test", "100.64.0.1", 443, "https", "Welcome", "nginx", "", "", "", 64500, "Network A"]]
    e = {"fofa": {"records": rows}, "source_status": {"fofa": {"status": "hit"}}}
    hosting = _hosting_layer(e)
    assert hosting["status"] == "partial"
    assert _request_layer(hosting, {"required": False})["status"] == "partial"
    rows.append([*rows[0][:-1], "Network B"])
    first = _hosting_layer(e)
    rows.reverse()
    second = _hosting_layer(e)
    assert first["status"] == second["status"] == "partial"
    assert first["evidence"].get("provider") == second["evidence"].get("provider")


def test_full_denominator_includes_disabled_deferred_and_not_applicable() -> None:
    targets = [Target("a.example", "domain"), Target("100.64.0.1", "ip")]
    providers = [SimpleNamespace(name="fofa", applies_to=["domain", "ip"], required_env=("UNUSED",)),
                 SimpleNamespace(name="basic", applies_to=["ip"], required_env=())]
    r = build_coverage(targets, providers, [], {}, case_id="fixture")
    assert r["target_count"] == 2
    assert r["targets"][0]["source_status"]["fofa"]["status"] == "disabled"
    assert r["targets"][0]["source_status"]["basic"]["reason"] == "not_applicable"
    assert r["targets"][1]["source_status"]["basic"]["status"] == "skipped"
    assert r["unresolved_cells"] == 3 and not r["coverage_complete"]


def test_disabled_batch_emits_case_bound_coverage_without_network(tmp_path, monkeypatch) -> None:
    from fxapk.core import registry
    monkeypatch.setattr(registry, "discover_enrichers", lambda: [SimpleNamespace(
        name="fofa", active=False, applies_to=["domain"], required_env=("UNUSED",))])
    monkeypatch.delenv("UNUSED", raising=False)
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example\nb.example\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["enrich", "batch", "--targets", str(targets), "--out", str(tmp_path / "out"),
                                    "--no-dry-run", "--case-id", "fixture", "--providers", "fofa"])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    from pathlib import Path
    coverage = json.loads(Path(summary["coverage"]).read_text(encoding="utf-8"))
    assert coverage["case_id"] == "fixture" and len(coverage["targets"]) == 2
    assert summary["completed_with_gaps"]
    assert all(r["source_status"]["fofa"]["status"] == "disabled" for r in coverage["targets"])
    mismatch = CliRunner().invoke(app, ["enrich", "batch", "--targets", str(targets), "--out", str(tmp_path / "out"),
        "--no-dry-run", "--case-id", "another-case", "--providers", "fofa"])
    assert mismatch.exit_code == 2 and "身份不符" in mismatch.output
    assert len(list((tmp_path / "out").glob("coverage-*.json"))) == 1
    (tmp_path / "out" / "enrich.ndjson").write_text("not-json\n", encoding="utf-8")
    corrupt = CliRunner().invoke(app, ["enrich", "batch", "--targets", str(targets), "--out", str(tmp_path / "out"),
        "--no-dry-run", "--case-id", "fixture", "--providers", "fofa"])
    assert corrupt.exit_code == 0, corrupt.output
    corrupt_summary = json.loads(corrupt.stdout)
    corrupt_coverage = json.loads(Path(corrupt_summary["coverage"]).read_text(encoding="utf-8"))
    assert corrupt_coverage["ledger_bad_lines"] == 1
    assert not corrupt_coverage["ledger_complete"] and not corrupt_coverage["coverage_complete"]


def test_hit_with_truncated_payload_is_not_complete_coverage() -> None:
    providers = [SimpleNamespace(name="synthetic", applies_to=["ip"], required_env=())]
    records = [{"target": "100.64.0.1", "source_status": {"synthetic": {"status": "hit"}},
                "enrichment": {"synthetic": {"records_truncated": True}}}]
    coverage = build_coverage([Target("100.64.0.1", "ip")], providers, records, {}, case_id="fixture")
    assert coverage["source_outcomes"] == {"hit": 1}
    assert not coverage["coverage_complete"] and coverage["unresolved_cells"] == 1


def test_retained_entity_is_exact_and_request_secrets_are_not_in_metadata(tmp_path) -> None:
    body = b'{"result": [1, 2]}'
    response = SimpleNamespace(url="https://user:password@api.example/private-key?key=secret", status_code=403,
                               iter_content=lambda _: iter([body]), close=lambda: None)
    # requests.Response exposes content from _content after bounded consumption.
    class FakeResponse:
        url = response.url
        status_code = response.status_code
        iter_content = staticmethod(response.iter_content)
        close = staticmethod(response.close)
        @property
        def content(self):
            return self._content
    with capture_responses(tmp_path / "raw-responses") as records:
        _cap_body(FakeResponse(), 1000)
    assert len(records) == 1
    record = records[0]
    assert (tmp_path / record["relpath"]).read_bytes() == body
    assert record["sha256"] == hashlib.sha256(body).hexdigest()
    assert record["source_origin"] == "https://api.example"
    assert not any(x in json.dumps(record) for x in ("password", "secret", "private-key"))


def test_raw_write_failure_is_visible_and_does_not_fake_retention(tmp_path) -> None:
    from fxapk.core.response_evidence import retain_response
    invalid = tmp_path / "file"
    invalid.write_text("exists")
    with capture_responses(invalid) as records:
        retain_response(SimpleNamespace(content=b"{}", status_code=200, url="https://api.example"))
    assert records[0]["status"] == "failed" and "relpath" not in records[0]


def test_esa_product_is_separate_from_carrier_and_headers_do_not_confirm_origin() -> None:
    from fxapk.core.attribution import build_ip_attribution, build_endpoint_attribution, score_edge_provider
    headers = {"Server": "ESA", "EagleId": "synthetic-request-id", "Via": "ens-cache1.example[1,0]"}
    edge = score_edge_provider({"response_headers": headers})
    assert edge and edge["name"] == "阿里云 ESA" and edge["tier"] == "probable"
    single = score_edge_provider({"response_headers": {"Server": "ESA"}})
    assert single and single["tier"] == "possible"
    view = build_ip_attribution("100.64.0.1", {"asn": {"asn": 64500, "org": "China Telecom"},
        "response_headers": headers})
    assert view["origin_network"]["organization"] == "China Telecom"
    assert view["edge_provider"]["name"] == "阿里云 ESA"
    assert view["hosting_provider"]["name"] is None and view["service_operator"]["name"] is None
    enrichment = {"response_headers": headers, "source_status": {"response_headers": {"status": "hit"}}}
    endpoint_view = build_endpoint_attribution("ip", "100.64.0.1", enrichment)
    assert endpoint_view and endpoint_view["ips"][0]["edge_provider"]["name"] == "阿里云 ESA"
    enrichment["source_status"]["response_headers"]["status"] = "failed"
    assert build_endpoint_attribution("ip", "100.64.0.1", enrichment) is None


def test_resume_verifies_retained_response_bytes(tmp_path, monkeypatch):
    from pathlib import Path
    from fxapk.core import registry
    from fxapk.core.models import EnrichmentResult
    from fxapk.core.response_evidence import retain_response
    calls = []
    class Provider:
        name = "synthetic"
        active = False
        applies_to = ["domain"]
        required_env = ()
        def enrich(self, endpoint):
            calls.append(endpoint.value)
            retain_response(SimpleNamespace(content=b"fixture", status_code=200, url="https://api.example"))
            return EnrichmentResult(provider=self.name, ok=True, data={"record": "fixture"})
    monkeypatch.setattr(registry, "discover_enrichers", lambda: [Provider()])
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example\n", encoding="utf-8")
    out = tmp_path / "out"
    args = ["enrich", "batch", "--targets", str(targets), "--out", str(out),
            "--no-dry-run", "--case-id", "fixture", "--providers", "synthetic", "--retain-responses"]
    first = CliRunner().invoke(app, args)
    assert first.exit_code == 0, first.output
    assert json.loads(first.stdout)["response_archive_complete"] is True
    artifact = next((out / "raw-responses").glob("*.body"))
    artifact.write_bytes(b"corrupt")
    second = CliRunner().invoke(app, args)
    assert second.exit_code == 0, second.output
    summary = json.loads(second.stdout)
    assert summary["response_archive_complete"] is False
    assert summary["completed_with_gaps"] is True
    coverage = json.loads(Path(summary["coverage"]).read_text(encoding="utf-8"))
    state = coverage["targets"][0]["source_status"]["synthetic"]
    assert state["raw_response_evidence"]["status"] == "invalid"
    assert calls == ["a.example"]


def _response(body: bytes, url: str = "https://api.example/v1/lookup") -> SimpleNamespace:
    return SimpleNamespace(content=body, status_code=200, url=url)


def test_retained_relpath_resolves_from_parent_for_any_root_name(tmp_path) -> None:
    """A47：根目录不叫 raw-responses 时也写到 <root>/raw-responses，relpath 相对 <root> 可回查。"""
    from fxapk.core.response_evidence import retain_response, verify_retention
    root = tmp_path / "evidence"
    with capture_responses(root) as records:
        retain_response(_response(b"payload"))
    (record,) = records
    assert record["status"] == "retained"
    assert (root / record["relpath"]).read_bytes() == b"payload"
    assert verify_retention({"status": "retained", "artifacts": records}, root)


def test_retention_limits_skip_bodies_visibly(tmp_path, monkeypatch) -> None:
    from fxapk.core import response_evidence as evidence
    monkeypatch.setattr(evidence, "MAX_RETAINED_ARTIFACTS", 2)
    monkeypatch.setattr(evidence, "MAX_RETAINED_BYTES", 10)
    root = tmp_path / "raw-responses"
    with capture_responses(root) as records:
        evidence.retain_response(_response(b"x" * (evidence.MAX_ARTIFACT_BYTES + 1)))
        evidence.retain_response(_response(b"1234"))
        evidence.retain_response(_response(b"1234567"))  # 4 + 7 > 10
        evidence.retain_response(_response(b"12"))
        evidence.retain_response(_response(b"3"))  # 第 3 份留存超过数量上限
    assert [r["status"] for r in records] == ["skipped", "retained", "skipped", "retained", "skipped"]
    skipped = [r for r in records if r["status"] == "skipped"]
    assert all(r["reason"] == "response_evidence_limit_exceeded" and "relpath" not in r for r in skipped)
    assert skipped[0]["bytes"] == evidence.MAX_ARTIFACT_BYTES + 1 and len(skipped[0]["sha256"]) == 64
    assert sorted(p.read_bytes() for p in root.iterdir()) == [b"12", b"1234"]
    assert not evidence.verify_retention({"status": "retained", "artifacts": records}, tmp_path)


def _retain_all(root, bodies):
    from fxapk.core.response_evidence import retain_response
    with capture_responses(root) as records:
        for body in bodies:
            retain_response(_response(body))
    return records


def _assert_skipped(record, size) -> None:
    assert record["status"] == "skipped"
    assert record["reason"] == "response_evidence_limit_exceeded"
    assert record["bytes"] == size and len(record["sha256"]) == 64
    assert "relpath" not in record


def test_single_artifact_limit_alone_with_default_total_budget(tmp_path) -> None:
    """A47 单件上限独立验证：总量与件数均充足（默认 32 MiB / 256），只有单件判断能拦 4 MiB + 1。"""
    from fxapk.core import response_evidence as evidence
    root = tmp_path / "raw-responses"
    limit = evidence.MAX_ARTIFACT_BYTES
    assert limit == 4 * 1024**2 and evidence.MAX_RETAINED_BYTES >= 2 * limit + 1
    records = _retain_all(root, [b"a" * limit, b"b" * (limit + 1)])
    assert records[0]["status"] == "retained" and records[0]["bytes"] == limit
    assert (tmp_path / records[0]["relpath"]).stat().st_size == limit
    _assert_skipped(records[1], limit + 1)
    assert len(list(root.iterdir())) == 1
    assert not evidence.verify_retention({"status": "retained", "artifacts": records}, tmp_path)


def test_total_budget_limit_alone_boundary(tmp_path, monkeypatch) -> None:
    """总量上限独立验证：单件与件数充足，累计恰好等于预算可留存，再多 1 字节跳过。"""
    from fxapk.core import response_evidence as evidence
    monkeypatch.setattr(evidence, "MAX_RETAINED_BYTES", 10)
    root = tmp_path / "raw-responses"
    records = _retain_all(root, [b"123456", b"7890", b"x", b""])
    assert [r["status"] for r in records] == ["retained", "retained", "skipped", "retained"]
    _assert_skipped(records[2], 1)
    assert sum(p.stat().st_size for p in root.iterdir()) == 10


def test_artifact_count_limit_alone_boundary(tmp_path, monkeypatch) -> None:
    """件数上限独立验证：单件与总量充足，第 N 件留存、第 N+1 件跳过。"""
    from fxapk.core import response_evidence as evidence
    monkeypatch.setattr(evidence, "MAX_RETAINED_ARTIFACTS", 3)
    root = tmp_path / "raw-responses"
    records = _retain_all(root, [b"1", b"2", b"3", b"4"])
    assert [r["status"] for r in records] == ["retained", "retained", "retained", "skipped"]
    _assert_skipped(records[3], 1)
    assert len(list(root.iterdir())) == 3


def test_retention_limits_hold_under_concurrent_retains_in_one_context(tmp_path, monkeypatch) -> None:
    """同一 capture_responses 上下文被多线程共享时，计数在锁内进行，不会超出件数与总量。"""
    import contextvars
    import threading
    from fxapk.core import response_evidence as evidence
    monkeypatch.setattr(evidence, "MAX_RETAINED_ARTIFACTS", 7)
    monkeypatch.setattr(evidence, "MAX_RETAINED_BYTES", 40)
    root = tmp_path / "raw-responses"
    barrier = threading.Barrier(16)
    with capture_responses(root) as records:
        context = contextvars.copy_context()

        def worker(index: int) -> None:
            barrier.wait()
            evidence.retain_response(_response(bytes([65 + index]) * 5))

        threads = [threading.Thread(target=context.copy().run, args=(worker, i)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    retained = [r for r in records if r["status"] == "retained"]
    assert len(records) == 16
    assert len(retained) == 7 and sum(r["bytes"] for r in retained) == 35
    assert all(r["status"] in {"retained", "skipped"} for r in records)
    assert len(list(root.iterdir())) == 7


def test_retention_budget_restarts_per_capture_context(tmp_path, monkeypatch) -> None:
    """预算按每个 capture_responses 上下文（一次 provider 调用）重新计数：两次调用各自可留满。"""
    from fxapk.core import response_evidence as evidence
    monkeypatch.setattr(evidence, "MAX_RETAINED_ARTIFACTS", 1)
    root = tmp_path / "raw-responses"
    first = _retain_all(root, [b"1", b"2"])
    second = _retain_all(root, [b"3", b"4"])
    assert [r["status"] for r in first + second] == ["retained", "skipped", "retained", "skipped"]
    assert len(list(root.iterdir())) == 2


try:
    from hypothesis import given, settings, strategies as st  # noqa: E402
except ModuleNotFoundError as exc:
    if exc.name != "hypothesis":
        raise
else:
    @settings(max_examples=150, deadline=None)
    @given(
        sizes=st.lists(st.integers(min_value=0, max_value=12), max_size=24),
        per_item=st.integers(min_value=0, max_value=10),
        total=st.integers(min_value=0, max_value=40),
        count=st.integers(min_value=0, max_value=8),
    )
    def test_retention_limits_property(tmp_path_factory, sizes, per_item, total, count) -> None:
        """任意件数与大小序列：每件留存 ≤ 单件上限、累计 ≤ 总量、件数 ≤ 上限；判定与贪心参考模型一致。"""
        from fxapk.core import response_evidence as evidence
        root = tmp_path_factory.mktemp("prop") / "raw-responses"
        saved = (evidence.MAX_ARTIFACT_BYTES, evidence.MAX_RETAINED_BYTES, evidence.MAX_RETAINED_ARTIFACTS)
        evidence.MAX_ARTIFACT_BYTES, evidence.MAX_RETAINED_BYTES, evidence.MAX_RETAINED_ARTIFACTS = per_item, total, count
        try:
            records = _retain_all(root, [b"z" * size for size in sizes])
        finally:
            evidence.MAX_ARTIFACT_BYTES, evidence.MAX_RETAINED_BYTES, evidence.MAX_RETAINED_ARTIFACTS = saved
        used = kept = 0
        for size, record in zip(sizes, records, strict=True):
            fits = size <= per_item and kept < count and used + size <= total
            assert record["status"] == ("retained" if fits else "skipped")
            assert record["bytes"] == size
            if fits:
                used += size
                kept += 1
            else:
                assert record["reason"] == "response_evidence_limit_exceeded" and "relpath" not in record
        files = list(root.iterdir()) if root.exists() else []
        assert len(files) == kept and sum(p.stat().st_size for p in files) == used
