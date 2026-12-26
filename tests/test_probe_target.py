import base64
import hashlib
import json
import math
from copy import deepcopy

import pytest
from typer.testing import CliRunner


def report():
    from fxapk.core.models import Endpoint, Report
    from fxapk.report.json import to_dict
    return to_dict(Report("test.example.app", {"sample_sha256": "a" * 64}, [],
                          [Endpoint("192.0.2.1", "ip"), Endpoint("api.example.test", "domain")], [], []))


def test_plan_default_zero_dns_and_no_writes(tmp_path, monkeypatch):
    from fxapk.cli import app
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("plan resolved"))
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report()), encoding="utf-8")
    result = CliRunner().invoke(app, ["probe-target", str(path), "--target", "192.0.2.1", "--business-host", "api.example.test",
                                      "--allow", "192.0.2.1", "--out", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["status"] == "planned"
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("change", [{"checks": ["resource"]}, {"max_requests": 0}, {"max_requests": 7},
                                    {"max_bytes": 0}, {"window": 601}, {"business_host": "api.example.test/path"}])
def test_plan_rejects_unsupported_or_unbounded_requests(change):
    from fxapk.core.probe_target import build_plan
    args = {"target": "192.0.2.1", "business_host": "api.example.test", "allow": ["192.0.2.1"],
            "checks": ["tls"], "max_requests": 6, "max_bytes": 2 * 1024 * 1024, "window": 600}
    args.update(change)
    with pytest.raises(ValueError):
        build_plan(report(), **args)


def test_allowlist_is_required_before_any_dns(tmp_path, monkeypatch):
    from fxapk.core import probe_target as pt
    monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: pytest.fail("unallowed target accessed"))
    plan = pt.build_plan(report(), target="192.0.2.1", business_host="api.example.test", allow=[])
    result = pt.run_plan(plan, tmp_path, report(), authorized=True)
    assert json.loads(result.read_text())["outcome"] == "skipped_not_allowed"


def test_tls_binding_and_archive_do_not_become_app_contact_or_origin(tmp_path, monkeypatch):
    from fxapk.core import probe_target as pt
    from fxapk.core.models import OBSERVED_CONTACT_SOURCES
    base = report()
    before = deepcopy(base)
    der = b"synthetic-certificate"
    monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: ({"check": "tls", "outcome": "tls_binding_observed",
        "peer_ip": "192.0.2.1", "sni": "api.example.test", "host_header": None,
        "observed_at": "2026-11-09T00:00:00Z", "certificate_sha256": hashlib.sha256(der).hexdigest(),
        "san": ["api.example.test"], "tls_verified": True}, der))
    plan = pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"])
    receipt = pt.run_plan(plan, tmp_path, base, authorized=True)
    saved = json.loads((receipt.parent / "report.json").read_text())
    assert base == before
    assert saved["meta"]["mode"] == "authorized-active"
    ep = saved["endpoints"][0]
    assert ep["enrichment"]["active_observation"][0]["certificate_ownership"]["status"] == "unknown"
    assert ep["evidences"][-1]["source"] == "active-probe"
    assert "active-probe" not in OBSERVED_CONTACT_SOURCES
    assert "origin" not in ep["enrichment"]
    assert "runtime" not in ep["enrichment"]
    manifest = json.loads((receipt.parent / "SHA256.json").read_text())
    assert all(hashlib.sha256((receipt.parent / path).read_bytes()).hexdigest() == sha for path, sha in manifest.items())


def test_certificate_ownership_requires_signature_bound_to_der_and_host(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from fxapk.core.probe_target import verify_certificate_ownership
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    claim = {"schema": "fxapk-certificate-ownership-1", "certificate_sha256": "a" * 64,
             "business_host": "api.example.test", "cdn_managed": False, "basis": "provider_record"}
    signed = json.dumps(claim, sort_keys=True, separators=(",", ":")).encode()
    attestation = json.dumps({"claim": claim, "signature": base64.b64encode(key.sign(signed)).decode()}).encode()
    result = verify_certificate_ownership(attestation, public, "a" * 64, "api.example.test")
    assert result["status"] == "verified" and result["material_sha256"] == hashlib.sha256(attestation).hexdigest()
    assert verify_certificate_ownership(attestation, public, "b" * 64, "api.example.test")["status"] == "unknown"
    changed = json.loads(attestation)
    changed["claim"]["business_host"] = "other.example.test"
    assert verify_certificate_ownership(json.dumps(changed).encode(), public, "a" * 64, "other.example.test")["status"] == "unknown"


def test_active_receipt_only_licenses_certificate_signal_with_independent_material(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from fxapk.core import probe_target as pt
    from fxapk.core.report_io import report_from_dict
    from fxapk.core.closure.layers import assemble_target_closure
    from fxapk.attribution.assemble import _ip_signal_features, _ip_entity
    from fxapk.attribution.roles import RoleSignal
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    der = b"synthetic certificate"
    sha = hashlib.sha256(der).hexdigest()
    claim = {"schema": "fxapk-certificate-ownership-1", "certificate_sha256": sha, "business_host": "api.example.test", "cdn_managed": False, "basis": "provider_record"}
    material = json.dumps({"claim": claim, "signature": base64.b64encode(key.sign(json.dumps(claim, sort_keys=True, separators=(",", ":")).encode())).decode()}).encode()
    monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: ({"check": "tls", "outcome": "tls_binding_observed", "peer_ip": "192.0.2.1",
        "sni": "api.example.test", "host_header": None, "observed_at": "2026-11-09T00:00:00Z", "certificate_sha256": sha, "tls_verified": True}, der))
    base = report()
    baseline = assemble_target_closure(report_from_dict(base).endpoints[0])
    base["meta"]["closure"] = {"status": "partial", "targets": [deepcopy(baseline)]}
    plan = pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"])
    path = pt.run_plan(plan, tmp_path, base, authorized=True, ownership_material=material, ownership_key=public)
    ep = report_from_dict(json.loads((path.parent / "report.json").read_text())).endpoints[0]
    published = json.loads((path.parent / "report.json").read_text())
    assert published["meta"]["network_attribution"]["phase"] == "probe-target"
    assert published["meta"]["closure"]["targets"][0]["layers"]["request_target"]["evidence"]["active_evidence"]
    assert published["meta"]["closure"]["status"] == "partial"
    ip = _ip_entity(ep.value)
    assert ip is not None
    def signals(entry=None):
        return {f.signal for f in _ip_signal_features(ip, entry or {}, endpoint=ep)}
    assert RoleSignal.BUSINESS_CERTIFICATE in signals()
    assert RoleSignal.DIRECT_CONNECTION not in signals()
    assert RoleSignal.BUSINESS_CERTIFICATE not in signals({"edge_provider": {"tier": "possible"}})
    projected = assemble_target_closure(ep)
    assert projected["layers"]["request_target"]["evidence"]["active_evidence"]
    assert {k: v["status"] for k, v in projected["layers"].items()} == {k: v["status"] for k, v in baseline["layers"].items()}
    assert projected["origin"] == baseline["origin"]
    ep.enrichment["active_observation"][0]["certificate_ownership"] = {"status": "verified"}
    assert RoleSignal.BUSINESS_CERTIFICATE not in signals()


def test_execute_is_explicit_and_report_binding_cannot_change(tmp_path, monkeypatch):
    from fxapk.core import probe_target as pt
    monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: pytest.fail("must not execute"))
    base = report()
    plan = pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"])
    with pytest.raises(ValueError):
        pt.run_plan(plan, tmp_path, base)
    changed = deepcopy(base)
    changed["meta"]["sample_sha256"] = "b" * 64
    with pytest.raises(ValueError):
        pt.run_plan(plan, tmp_path, changed, authorized=True)


def test_cli_accepts_documented_budget_units(tmp_path):
    from fxapk.cli import app
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report()), encoding="utf-8")
    result = CliRunner().invoke(app, ["probe-target", str(path), "--target", "192.0.2.1", "--business-host", "api.example.test",
                                    "--max-bytes", "2MiB", "--window", "10m"])
    assert result.exit_code == 0, result.output
    planned = json.loads(result.stdout)
    assert planned["window"] == 600 and planned["max_bytes"] == 2 * 1024 * 1024


@pytest.mark.parametrize("failure", [None, "tls_rejected", "oversized", "san_mismatch"])
def test_tls_probe_preserves_sni_verification_and_limits_material(monkeypatch, failure):
    from types import SimpleNamespace
    from fxapk.core import probe_target as pt
    closed = []
    estimates: list[float] = []
    class Sock:
        def getpeername(self): return ("192.0.2.1", 443)
        def settimeout(self, value): assert 0 < value <= 15
        def close(self): closed.append(True)
        def getpeercert(self, binary_form=False):
            if binary_form:
                return b"synthetic-der"
            return {"subjectAltName": [("DNS", "other.example.test" if failure == "san_mismatch" else "api.example.test")]}
    sock = Sock()
    context = SimpleNamespace(minimum_version=None)
    def wrap(raw, *, server_hostname):
        assert raw is sock and server_hostname == "api.example.test"
        assert context.minimum_version == pt.ssl.TLSVersion.TLSv1_2
        if failure == "tls_rejected":
            raise pt.ssl.SSLError("rejected")
        return sock
    context.wrap_socket = wrap
    def resolve(*_args: object, timeout: float) -> list[str]:
        estimates.append(timeout)
        return ["192.0.2.1"]

    def connect(*_args: object, timeout: float, **_kwargs: object) -> Sock:
        estimates.append(timeout)
        return sock

    # The original deadline subtraction yields 15.000000000000057 here.
    start = math.nextafter(511.0, -math.inf)
    monkeypatch.setattr(pt, "time", SimpleNamespace(monotonic=lambda: start))
    monkeypatch.setattr(pt, "resolve_public", resolve)
    monkeypatch.setattr(pt, "connect_first", connect)
    monkeypatch.setattr(pt.ssl, "create_default_context", lambda: context)
    plan = pt.build_plan(report(), target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"], max_bytes=1 if failure == "oversized" else 1024)
    result, der = pt.probe_tls(plan)
    assert estimates == [15, 15]
    assert closed == [True]
    if failure in ("tls_rejected", "oversized"):
        assert result["outcome"] == "failed" and der == b""
    elif failure == "san_mismatch":
        assert result["outcome"] == "san_binding_unverified"
    else:
        assert result["outcome"] == "tls_binding_observed" and result["peer_ip"] == "192.0.2.1"
        assert result["certificate_sha256"] == hashlib.sha256(der).hexdigest()


@pytest.mark.parametrize(
    ("window", "resolve_elapsed", "connect_elapsed", "expected_events", "expected_outcome"),
    [
        pytest.param(5, 0, 0, [
            ("resolve", 5), ("connect", 5), ("socket", 5), "tls-context", "tls-wrap", "close",
        ], "tls_binding_observed", id="short-window"),
        pytest.param(15, 2, 2, [
            ("resolve", 15), ("connect", 13), ("socket", 11), "tls-context", "tls-wrap", "close",
        ], "tls_binding_observed", id="elapsed-time-reduces-budget"),
        pytest.param(15, 15, 0, [
            ("resolve", 15),
        ], "failed", id="expired-before-connect"),
        pytest.param(15, 2, 13, [
            ("resolve", 15), ("connect", 13), "close",
        ], "failed", id="expired-after-connect"),
    ],
)
def test_tls_probe_spends_one_timeout_budget(
    monkeypatch, window, resolve_elapsed, connect_elapsed, expected_events, expected_outcome,
):
    from types import SimpleNamespace
    from fxapk.core import probe_target as pt

    now = 512.0
    events: list[tuple[str, float] | str] = []
    peer_ip, host = "192.0.2.1", "api.example.test"
    certificate = b"synthetic-der"

    class Sock:
        def getpeername(self):
            return peer_ip, 443

        def settimeout(self, value: float) -> None:
            events.append(("socket", value))

        def getpeercert(self, binary_form=False):
            return certificate if binary_form else {"subjectAltName": [("DNS", host)]}

        def close(self) -> None:
            events.append("close")

    sock = Sock()

    def resolve(*_args: object, timeout: float) -> list[str]:
        nonlocal now
        events.append(("resolve", timeout))
        now += resolve_elapsed
        return [peer_ip]

    def connect(*_args: object, timeout: float, **_kwargs: object) -> Sock:
        nonlocal now
        events.append(("connect", timeout))
        now += connect_elapsed
        return sock

    def wrap(raw: Sock, *, server_hostname: str) -> Sock:
        assert raw is sock and server_hostname == host
        events.append("tls-wrap")
        return sock

    def create_context() -> SimpleNamespace:
        events.append("tls-context")
        return SimpleNamespace(wrap_socket=wrap)

    monkeypatch.setattr(pt, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(pt, "resolve_public", resolve)
    monkeypatch.setattr(pt, "connect_first", connect)
    monkeypatch.setattr(pt.ssl, "create_default_context", create_context)
    plan = pt.build_plan(report(), target=peer_ip, business_host=host, allow=[peer_ip], window=window)

    result, der = pt.probe_tls(plan)

    assert events == expected_events
    assert result["outcome"] == expected_outcome
    if expected_outcome == "failed":
        assert result["error_type"] == "TimeoutError"
        assert result["tls_verified"] is False
        assert der == b""
    else:
        assert result["tls_verified"] is True
        assert der == certificate


def test_future_report_schema_is_not_written():
    from fxapk.core import probe_target as pt
    base = report()
    base["schema_version"] = "999.0"
    with pytest.raises(ValueError):
        pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=[])


def test_followup_projection_preserves_each_active_receipt_and_certificate(tmp_path, monkeypatch):
    from fxapk.core import probe_target as pt
    base = report()
    result = None
    for index in (1, 2):
        der = f"synthetic-certificate-{index}".encode()
        sha = hashlib.sha256(der).hexdigest()
        monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: ({"check": "tls", "outcome": "tls_binding_observed",
            "peer_ip": "192.0.2.1", "sni": "api.example.test", "host_header": None,
            "observed_at": f"2026-11-09T00:00:0{index}Z", "tls_verified": True, "certificate_sha256": sha}, der))
        plan = pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"])
        result = pt.run_plan(plan, tmp_path, base, authorized=True)
        base = json.loads((result.parent / "report.json").read_text())
    assert result is not None
    evidence = base["endpoints"][0]["evidences"]
    assert len({e["locator"]["stored_path"] for e in evidence}) == 2
    for row in evidence:
        data = (result.parent / row["locator"]["stored_path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["provenance"]["artifact_sha256"]
        assert (result.parent / "certificates" / (row["provenance"]["certificate_sha256"] + ".der")).is_file()
    base["endpoints"][0]["enrichment"]["active_observation"][0]["outcome"] = "tampered"
    monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: pytest.fail("invalid prior material must fail before network"))
    plan = pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"])
    with pytest.raises(ValueError, match="prior_active_receipt_hash_mismatch"):
        pt.run_plan(plan, tmp_path, base, authorized=True)


def test_run_plan_upgrades_report_mode_to_authorized_active(tmp_path, monkeypatch):
    from fxapk.core import probe_target as pt
    base = report()
    base["meta"]["mode"] = "passive"
    der = b"synthetic-certificate"
    monkeypatch.setattr(pt, "probe_tls", lambda *a, **k: ({"check": "tls", "outcome": "tls_binding_observed",
        "peer_ip": "192.0.2.1", "sni": "api.example.test", "host_header": None,
        "observed_at": "2026-11-09T00:00:00Z", "certificate_sha256": hashlib.sha256(der).hexdigest(),
        "san": ["api.example.test"], "tls_verified": True}, der))
    plan = pt.build_plan(base, target="192.0.2.1", business_host="api.example.test", allow=["192.0.2.1"])
    receipt = pt.run_plan(plan, tmp_path, base, authorized=True)
    saved = json.loads((receipt.parent / "report.json").read_text())
    assert base["meta"]["mode"] == "passive"
    assert saved["meta"]["mode"] == "authorized-active"


def test_probe_target_multi_check_corroboration_confirms_origin_and_cli_reports_status(
    tmp_path, monkeypatch
):
    from pathlib import Path
    from fxapk.cli import app
    from fxapk.core import probe_checks as pc
    from fxapk.core import probe_target as pt

    der = b"synthetic-non-cdn-cert"
    cert_sha = hashlib.sha256(der).hexdigest()
    monkeypatch.setattr(
        pt,
        "probe_tls",
        lambda *a, **k: (
            {
                "check": "tls",
                "outcome": "tls_binding_observed",
                "peer_ip": "192.0.2.1",
                "sni": "api.example.test",
                "host_header": None,
                "observed_at": "2026-11-09T00:00:00Z",
                "certificate_sha256": cert_sha,
                "certificate_subject": {"organizationName": "Acme Direct Corp"},
                "san": ["api.example.test"],
                "tls_verified": True,
                "origin_status": "candidate_matched",
                "matched_signals": ["tls_match"],
            },
            der,
        ),
    )

    def observe_host_compare(request, **kwargs):
        raw = b"business-payload" if request["label"] == "business" else b"default-vhost"
        return {
            **request,
            "outcome": "observed",
            "observed_at": "2026-11-09T00:00:00Z",
            "peer_ip": "192.0.2.1",
            "http_status": 200,
            "body_complete": True,
            "representation_complete": True,
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "body_base64": base64.b64encode(raw).decode(),
            "consumed_bytes": len(raw),
            "tls_verified": True,
            "certificate_sha256": cert_sha,
            "certificate_san": ["api.example.test"],
        }

    # 1. Same-IP tls + host-compare alone NEVER confirms origin (caps at candidate_matched).
    monkeypatch.setattr(pc, "observe_http", observe_host_compare)
    base_path = tmp_path / "base.json"
    base_path.write_text(json.dumps(report()), encoding="utf-8")
    out_same_ip = tmp_path / "probe_same_ip"
    res_same = CliRunner().invoke(
        app,
        [
            "probe-target",
            str(base_path),
            "--target",
            "192.0.2.1",
            "--business-host",
            "api.example.test",
            "--allow",
            "192.0.2.1",
            "--checks",
            "tls,host-compare",
            "--url",
            "https://api.example.test/public",
            "--execute",
            "--mode",
            "authorized-active",
            "--out",
            str(out_same_ip),
        ],
    )
    assert res_same.exit_code == 0, res_same.output
    cli_same = json.loads(res_same.stdout)
    assert cli_same["origin_status"] == "candidate_matched"
    saved_same = json.loads((Path(cli_same["receipt"]).parent / "report.json").read_text(encoding="utf-8"))
    biz_same = next(ep for ep in saved_same["endpoints"] if ep["value"] == "api.example.test")
    assert "origin" not in biz_same.get("enrichment", {})

    # 2. Independent-IP resource + tls on non-CDN candidate confirms origin!
    def observe_resource(request, **kwargs):
        raw = b"shared-static-asset"
        peer = "198.51.100.10" if request["label"] == "reference" else "192.0.2.1"
        return {
            **request,
            "outcome": "observed",
            "observed_at": "2026-11-09T00:00:00Z",
            "peer_ip": peer,
            "http_status": 200,
            "body_complete": True,
            "representation_complete": True,
            "body_bytes": len(raw),
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "body_base64": base64.b64encode(raw).decode(),
            "consumed_bytes": len(raw),
            "tls_verified": False,
        }

    monkeypatch.setattr(pc, "observe_http", observe_resource)
    out_confirmed = tmp_path / "probe_confirmed"
    res_conf = CliRunner().invoke(
        app,
        [
            "probe-target",
            str(base_path),
            "--target",
            "192.0.2.1",
            "--business-host",
            "api.example.test",
            "--allow",
            "192.0.2.1",
            "--allow",
            "api.example.test",
            "--checks",
            "tls,resource",
            "--resource-url",
            "https://api.example.test/static.json",
            "--execute",
            "--mode",
            "authorized-active",
            "--out",
            str(out_confirmed),
        ],
    )
    assert res_conf.exit_code == 0, res_conf.output
    cli_conf = json.loads(res_conf.stdout)
    assert cli_conf["origin_status"] == "confirmed"
    saved_conf = json.loads((Path(cli_conf["receipt"]).parent / "report.json").read_text(encoding="utf-8"))
    biz_conf = next(ep for ep in saved_conf["endpoints"] if ep["value"] == "api.example.test")
    assert biz_conf["enrichment"]["origin"]["status"] == "confirmed"
    assert biz_conf["enrichment"]["origin"]["confirmed"] is True
    assert biz_conf["enrichment"]["origin"]["ip"] == "192.0.2.1"

    # 3. Direct aggregate_origin_status guards: no TLS double-counting & CDN edge caps to not_confirmed.
    assert pt.aggregate_origin_status([
        {"check": "tls", "origin_status": "candidate_matched", "matched_signals": ["tls_match"]},
        {"check": "resource", "origin_status": "candidate_matched", "outcome": "resource_bytes_differ",
         "matched_signals": ["tls_san_covers_reference_host"]},
    ]) == "candidate_matched"
    assert pt.aggregate_origin_status([
        {"check": "tls", "origin_status": "candidate_matched", "matched_signals": ["tls_match"]},
        {"check": "resource", "origin_status": "not_confirmed", "reasons": ["candidate_is_cdn_edge"]},
    ]) == "not_confirmed"

    # 4. B1-6: compare_http("resource") folds ETag into body_match family and never confirms when body_match=False.
    base_row = {
        "outcome": "observed",
        "body_complete": True,
        "representation_complete": True,
        "sni": "api.example.test",
        "port": 443,
        "request_target": "/static.json",
        "method": "GET",
        "host_header": "api.example.test",
        "http_status": 200,
    }
    sha_a = "1" * 64
    sha_b = "2" * 64
    same_body_etag = pc.compare_http("resource", [
        {**base_row, "peer_ip": "198.51.100.10", "body_bytes": 10, "body_sha256": sha_a,
         "response_headers": [["etag", '"v1"'], ["last-modified", "Wed, 21 Oct 2026 07:28:00 GMT"]]},
        {**base_row, "peer_ip": "192.0.2.1", "body_bytes": 10, "body_sha256": sha_a,
         "response_headers": [["etag", '"v1"'], ["last-modified", "Wed, 21 Oct 2026 07:28:00 GMT"]]},
    ])
    assert same_body_etag["origin_status"] == "candidate_matched"
    assert "header_etag_match" in same_body_etag["matched_signals"]

    diff_body_tls_obj = pc.compare_http("resource", [
        {**base_row, "peer_ip": "198.51.100.10", "body_bytes": 10, "body_sha256": sha_a,
         "tls_verified": True, "certificate_sha256": "a" * 64, "certificate_san": ["api.example.test"],
         "response_headers": [["x-oss-hash-crc64ecma", "99"]]},
        {**base_row, "peer_ip": "192.0.2.1", "body_bytes": 10, "body_sha256": sha_b,
         "tls_verified": True, "certificate_sha256": "a" * 64, "certificate_san": ["api.example.test"],
         "response_headers": [["x-oss-hash-crc64ecma", "99"]]},
    ])
    assert diff_body_tls_obj["outcome"] == "resource_bytes_differ"
    assert diff_body_tls_obj["origin_status"] == "candidate_matched"
    assert pt._signal_families(
        ["body_sha256_match", "header_etag_match", "header_last_modified_match"]
    ) == {"body"}
    assert pt.aggregate_origin_status([
        {"check": "tls", "origin_status": "candidate_matched", "peer_ip": "192.0.2.1", "matched_signals": ["tls_match"]},
        {**diff_body_tls_obj, "peer_ip": "192.0.2.1"},
    ]) == "candidate_matched"

    missing_bytes = pc.compare_http("resource", [
        {**base_row, "peer_ip": "198.51.100.10", "body_sha256": sha_a},
        {**base_row, "peer_ip": "192.0.2.1", "body_sha256": sha_a},
    ])
    assert missing_bytes["outcome"] == "resource_bytes_differ"

