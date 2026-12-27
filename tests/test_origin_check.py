from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core import origin_check as oc
from fxapk.core import origin_enrichment as oe
from fxapk.core.models import Endpoint, Report
from fxapk.core.origin_projection import integrate_check, publish_projection
from fxapk.core.report_io import report_from_dict
from fxapk.report.json import to_dict


def base_report() -> dict:
    return to_dict(Report('com.example.fixture', {
        'case_id': 'fixture', 'sample_sha256': 'a' * 64, 'tool_version': '1.14.0', 'ruleset_digest': 'b' * 64},
        [], [Endpoint('cdn.example.test', 'domain')], [], []))


def plan(**kw) -> dict:
    return oc.build_plan('https://cdn.example.test/object', 'https://origin.example.test/object',
                         case_id='fixture', source_note='synthetic evidence', **kw)


def observed(request: dict, ip: str, body: bytes = b'synthetic object') -> dict:
    return {'request': request, 'connected_ip': ip, 'status': 'observed', 'http_status': 200,
            'observed_at': '2026-01-01T00:00:00+00:00', 'body_complete': True,
            'body_bytes': len(body), 'body_sha256': hashlib.sha256(body).hexdigest()}


def receipt(tmp_path: Path, **changes) -> tuple[dict, Path]:
    p = plan()
    ref, cand = observed(p['reference'], '192.0.2.1'), observed(p['candidate'], '192.0.2.2')
    cand.update(changes)
    check = {**p, 'status': 'executed', 'observations': {'reference': ref, 'candidate': cand},
             'assessment': oc.compare_resources(ref, cand)}
    path = tmp_path / 'origin-check.json'
    path.write_text(json.dumps(check), encoding='utf-8')
    return check, path


@pytest.mark.parametrize(('host', 'product', 'scope'), [
    ('bucket.oss-cn-hangzhou.aliyuncs.com', 'aliyun_oss', 'bucket_address'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.oss-cn-hangzhou.aliyuncs.com
    ('oss-cn-hangzhou.aliyuncs.com', 'aliyun_oss', 'regional_endpoint_only'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：oss-cn-hangzhou.aliyuncs.com
    ('bucket-123456.cos.ap-guangzhou.myqcloud.com', 'tencent_cos', 'bucket_address'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket-123456.cos.ap-guangzhou.myqcloud.com
    ('bucket.obs.cn-north-4.myhuaweicloud.com', 'huawei_obs', 'bucket_address'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.obs.cn-north-4.myhuaweicloud.com
    ('bucket.tos-cn-beijing.volces.com', 'volcengine_tos', 'bucket_address'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.tos-cn-beijing.volces.com
    ('bucket.bj.bcebos.com', 'baidu_bos', 'bucket_address'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.bj.bcebos.com
    ('bucket.ks3-cn-beijing.ksyuncs.com', 'kingsoft_ks3', 'bucket_address'),  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.ks3-cn-beijing.ksyuncs.com
])
def test_vendor_specific_storage_addresses(host, product, scope) -> None:
    result = oc.storage_address(host.upper() + '.')
    assert result and result['product'] == product and result['scope'] == scope
    assert oc.storage_address(host + '.attacker.test') is None


@pytest.mark.parametrize('host', ['bucket.cdn.bcebos.com', 'bucket.b0.aicdn.com', 'cdn.qiniudns.com',  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.b0.aicdn.com, bucket.cdn.bcebos.com, cdn.qiniudns.com
                                 'custom.example.test', 'bucket.oss-cn-beijing-internal.aliyuncs.com'])  # leak-scan: allow 合成且不联网的产品边界夹具；须保留厂商字面以检验后缀识别与误判：bucket.oss-cn-beijing-internal.aliyuncs.com
def test_cdn_custom_or_private_domains_not_called_storage_origins(host) -> None:
    assert oc.storage_address(host) is None


@pytest.mark.parametrize('url', ['ftp://example.test/a', 'https://u:p@example.test/a',
                                'https://example.test/a#fragment', 'https://example.test/a\nInjected:yes'])
def test_bad_request_rejected_before_network(url) -> None:
    with pytest.raises(ValueError):
        oc.build_plan(url, 'https://other.test/a', case_id='fixture', source_note='fixture')


def test_ip_override_keeps_virtual_host_and_sni() -> None:
    p = plan(candidate_ip='192.0.2.10')
    assert p['candidate']['host_header'] == 'origin.example.test'
    assert p['candidate']['sni'] == 'origin.example.test'
    assert p['candidate']['connect_ip'] == '192.0.2.10'


@pytest.mark.parametrize('address', ['127.0.0.1', '169.254.169.254', '10.0.0.1', '::1', '::ffff:127.0.0.1'])
def test_nonpublic_connections_rejected(address) -> None:
    with pytest.raises(ValueError):
        oc._resolve({'connect_ip': address})


@pytest.mark.parametrize('changes', [
    {'http_status': 403}, {'http_status': 302}, {'http_status': 206}, {'body_complete': False},
    {'status': 'failed'}, {'body_bytes': 0}, {'body_sha256': None},
])
def test_errors_truncation_empty_and_partial_content_never_match(tmp_path, changes) -> None:
    check, _ = receipt(tmp_path, **changes)
    assert check['assessment']['status'] == 'inconclusive'
    assert check['assessment']['origin_status'] == 'not_confirmed'


def test_same_resource_is_not_origin_confirmation_and_different_is_not_exclusion(tmp_path) -> None:
    check, _ = receipt(tmp_path)
    assert check['assessment']['status'] == 'resource_match'
    assert check['assessment']['origin_status'] == 'candidate_matched'
    assert check['assessment']['matched_signals'] == ['body_sha256_match']
    cand = check['observations']['candidate']
    cand['body_sha256'] = 'b' * 64
    diff = oc.compare_resources(check['observations']['reference'], cand)
    assert diff['status'] == 'content_differs'
    assert diff['origin_status'] == 'mismatch'
    cand['request'] = check['observations']['reference']['request']
    cand['connected_ip'] = '192.0.2.1'
    same_ip = oc.compare_resources(check['observations']['reference'], cand)
    assert same_ip['status'] == 'inconclusive'
    assert same_ip['origin_status'] == 'not_confirmed'


def test_body_cap_retains_partial_and_no_redirect_follow(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(oc, 'MAX_BYTES', 4)
    monkeypatch.setattr(oc, '_resolve', lambda _: '192.0.2.1')
    class Response:
        status = 302
        def getheaders(self):
            return [('Location', 'http://127.0.0.1/private')]
        def getheader(self, _):
            return None
        def read1(self, n):
            return b'abcde'[:n]
    calls = []
    class Connection:
        def __init__(self, request, address):
            calls.append(address)
        def request(self, *args, **kw):
            assert kw['headers']['Host'] == 'origin.example.test'
        def getresponse(self):
            return Response()
        def close(self):
            pass
    monkeypatch.setattr(oc, '_PinnedConnection', Connection)
    result = oc.fetch_resource(plan()['candidate'], tmp_path, 'candidate')
    assert calls == ['192.0.2.1'] and result['http_status'] == 302
    assert result['body_bytes'] == 4 and not result['body_complete']
    assert (tmp_path / 'candidate.body').read_bytes() == b'abcd'


def test_projection_survives_all_existing_public_consumers(tmp_path, monkeypatch) -> None:
    from fxapk.report import html, pdf, ioc
    from fxapk.report.digest import build_digest
    check, path = receipt(tmp_path)
    original = base_report()
    merged = integrate_check(original, check, path)
    assert original['leads'] == []
    assert integrate_check(merged, check, path) == merged
    roundtrip = to_dict(report_from_dict(merged))
    assert roundtrip['meta']['origin_checks'][0]['status'] == 'resource_match'
    assert roundtrip['meta']['origin_checks'][0]['origin_status'] == 'candidate_matched'
    assert roundtrip['leads'][0]['advice'] == '待核'
    assert roundtrip['leads'][0]['confidence'] == 'MEDIUM'
    assert not roundtrip['leads'][0]['is_runtime_contact']
    assert '源站候选匹配' in html.render_to_string(report_from_dict(roundtrip))
    assert '资源内容匹配' in ioc.leads_to_ioc_rows(roundtrip)[0]['origin_check_summary']
    assert build_digest(roundtrip)['origin_checks'][0]['origin_status'] == 'candidate_matched'
    monkeypatch.setattr(pdf, 'render', lambda *a, **kw: False)
    status = publish_projection(original, path)
    assert status['pdf'] == 'failed' and (tmp_path / 'report.json').is_file()
    assert '源站候选匹配' in (tmp_path / 'ioc.csv').read_text(encoding='utf-8-sig')


def test_mismatch_binding_blocks_execution(tmp_path, monkeypatch) -> None:
    report = tmp_path / 'report.json'
    original = base_report()
    original['meta']['case_id'] = 'other'
    report.write_text(json.dumps(original))
    monkeypatch.setattr(oc, '_resolve', lambda _: pytest.fail('network must not run'))
    result = CliRunner().invoke(app, ['origin-check', '--reference-url', 'https://cdn.example.test/a',
        '--candidate-url', 'https://other.test/a', '--case-id', 'fixture', '--source-note', 'fixture',
        '--report', str(report), '--mode', 'authorized-active'])
    assert result.exit_code == 2


def test_plan_does_not_resolve_fetch_or_enrich(tmp_path, monkeypatch) -> None:
    report = tmp_path / 'report.json'
    report.write_text(json.dumps(base_report()))
    monkeypatch.setattr(oc, '_resolve', lambda _: pytest.fail('no network in plan'))
    result = CliRunner().invoke(app, ['origin-check', '--reference-url', 'https://cdn.example.test/a',
        '--candidate-url', 'https://other.test/a', '--case-id', 'fixture', '--source-note', 'fixture', '--report', str(report)])
    assert result.exit_code == 0 and json.loads(result.stdout)['status'] == 'planned'


def test_existing_batch_disabled_status_reaches_report_and_summary(tmp_path, monkeypatch) -> None:
    from fxapk.core import registry
    monkeypatch.setattr(registry, 'discover_enrichers', lambda: [SimpleNamespace(
        name='fofa', active=False, applies_to=['domain', 'ip'], required_env=('ORIGIN_TEST_UNSET',))])
    monkeypatch.delenv('ORIGIN_TEST_UNSET', raising=False)
    check, path = receipt(tmp_path)
    enrichment = oe.enrich_origin_candidates(check, tmp_path, 'fofa')
    assert enrichment['status'] == 'partial'
    assert enrichment['coverage']['source_outcomes'] == {'disabled': 4}
    check['provider_enrichment'] = enrichment
    path.write_text(json.dumps(check))
    merged = integrate_check(base_report(), check, path)
    item = merged['meta']['origin_checks'][0]
    assert item['source_outcomes'] == {'disabled': 4}
    assert 'disabled' in item['detail']
    assert merged['endpoints'][0]['enrichment']['source_status']['fofa']['status'] == 'disabled'


def test_five_layer_provider_results_reach_projection_without_operator_claim(tmp_path) -> None:
    check, path = receipt(tmp_path)
    check['provider_enrichment'] = {'status': 'partial', 'records': [{
        'target': 'origin.example.test', 'enrichment': {'dns': {'ips': ['192.0.2.10'],
        'hosting': [{'ip': '192.0.2.10', 'asn': 64500, 'org': 'Tencent cloud'}]}}}],
        'coverage': {'targets': [{'target': 'origin.example.test', 'kind': 'domain',
        'source_status': {'dns': {'status': 'hit'}, 'fofa': {'status': 'failed'}}}],
        'source_outcomes': {'hit': 1, 'failed': 1}}}
    path.write_text(json.dumps(check))
    merged = integrate_check(base_report(), check, path)
    item = merged['meta']['origin_checks'][0]
    assert any('Tencent' in role for role in item['provider_roles'])
    assert '网络机构' in item['detail'] and 'failed' in item['detail']
    assert item['origin_status'] == 'candidate_matched'


def test_captured_edge_headers_reach_report_without_cross_ip_contamination(tmp_path) -> None:
    check, path = receipt(tmp_path)
    check['observations']['reference']['response_headers'] = [('Server', 'ESA'), ('EagleId', 'fixture'),
                                                             ('Via', 'ens-cache1.example[1,0]')]
    path.write_text(json.dumps(check))
    merged = integrate_check(base_report(), check, path)
    assert '阿里云 ESA' in merged['meta']['origin_checks'][0]['detail']
    reference = next(ep for ep in merged['endpoints'] if ep['value'] == 'cdn.example.test')
    assert reference['enrichment']['origin_check_edges'][0]['connected_ip'] == '192.0.2.1'
    assert reference['enrichment']['origin_check_edges'][0]['edge_provider']['tier'] == 'probable'
    candidate = next(ep for ep in merged['endpoints'] if ep['value'] == 'origin.example.test')
    assert 'origin_check_edges' not in candidate['enrichment']


def test_response_archive_gap_survives_batch_and_projection(tmp_path, monkeypatch) -> None:
    from fxapk.core import registry
    from fxapk.core.models import EnrichmentResult

    class SyntheticProvider:
        name = "synthetic"
        active = False
        applies_to = ["domain", "ip"]
        required_env = ()

        def enrich(self, endpoint):
            return EnrichmentResult(provider=self.name, ok=True, data={"record": "fixture"})

    monkeypatch.setattr(registry, "discover_enrichers", lambda: [SyntheticProvider()])
    check, path = receipt(tmp_path)
    enrichment = oe.enrich_origin_candidates(check, tmp_path, "synthetic")
    assert enrichment["coverage"]["coverage_complete"] is True
    assert enrichment["coverage"]["response_archive_complete"] is False
    assert enrichment["status"] == "partial"
    check["provider_enrichment"] = enrichment
    path.write_text(json.dumps(check), encoding="utf-8")
    projected = integrate_check(base_report(), check, path)
    assert projected["meta"]["origin_checks"][0]["enrichment_status"] == "partial"
    import importlib
    command = importlib.import_module("fxapk.commands.origin_check")
    monkeypatch.setattr(command, "run_check", lambda *a: path)
    monkeypatch.setattr(command, "enrich_origin_candidates", lambda *a: enrichment)
    monkeypatch.setattr(command, "publish_projection", lambda *a: {"pdf": "written"})
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(base_report()), encoding="utf-8")
    result = CliRunner().invoke(app, ["origin-check", "--reference-url", "https://cdn.example.test/object",
        "--candidate-url", "https://origin.example.test/object", "--case-id", "fixture",
        "--source-note", "synthetic", "--report", str(baseline), "--mode", "authorized-active"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["enrichment_status"] == "partial"


def test_multiple_distinct_origin_checks_append_and_dedup_by_check_id(tmp_path):
    check1, path1 = receipt(tmp_path)
    merged1 = integrate_check(base_report(), check1, path1)
    assert len(merged1["meta"]["origin_checks"]) == 1
    # Re-integrating the same check_id deduplicates idempotently.
    assert len(integrate_check(merged1, check1, path1)["meta"]["origin_checks"]) == 1

    p2 = oc.build_plan(
        'https://cdn.example.test/object',
        'https://origin2.example.test/object',
        case_id='fixture',
        source_note='synthetic evidence 2',
    )
    ref2, cand2 = observed(p2['reference'], '192.0.2.1'), observed(p2['candidate'], '192.0.2.3')
    check2 = {
        **p2,
        'status': 'executed',
        'observations': {'reference': ref2, 'candidate': cand2},
        'assessment': oc.compare_resources(ref2, cand2),
    }
    path2 = tmp_path / 'origin-check-2.json'
    path2.write_text(json.dumps(check2), encoding='utf-8')
    merged2 = integrate_check(merged1, check2, path2)
    assert len(merged2["meta"]["origin_checks"]) == 2
    assert len({row["check_id"] for row in merged2["meta"]["origin_checks"]}) == 2


def _make_x509_der(*, cn: str, san: list[str], org: str = "Acme Synthetic Corp") -> bytes:
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    name = x509.Name(attrs)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(host) for host in san]),
            critical=False,
        )
    )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_direct_ip_https_fetch_captures_tls_der_and_characteristic_headers(tmp_path, monkeypatch) -> None:
    der = _make_x509_der(cn="cdn.example.test", san=["cdn.example.test"])
    seen_requests: list[dict] = []

    class FakeSock:
        def getpeercert(self, binary_form: bool = False):
            return der if binary_form else {}

    class FakeResp:
        status = 200
        def getheaders(self):
            return [
                ("ETag", '"abc123"'),
                ("Last-Modified", "Wed, 21 Oct 2026 07:28:00 GMT"),
                ("Content-Type", "application/json"),
                ("Server", "AliyunOSS"),
                ("X-Oss-Request-Id", "req-999"),
            ]
        def getheader(self, _name: str):
            return None
        def read1(self, n: int) -> bytes:
            if not getattr(self, "_done", False):
                self._done = True
                return b'{"ok":true}'[:n]
            return b""

    class FakeConn:
        def __init__(self, request: dict, address: str):
            seen_requests.append(dict(request))
            self.sock = FakeSock()
        def request(self, *args, **kw):
            pass
        def getresponse(self):
            return FakeResp()
        def close(self):
            pass

    monkeypatch.setattr(oc, "_resolve", lambda _: "198.51.100.25")
    monkeypatch.setattr(oc, "_PinnedConnection", FakeConn)
    p = oc.build_plan(
        "https://cdn.example.test/data.json",
        "https://198.51.100.25/data.json",
        case_id="fixture",
        source_note="direct-ip-sni",
    )
    assert p["candidate"]["sni"] == "cdn.example.test"
    assert p["candidate"]["host_header"] == "cdn.example.test"
    obs = oc.fetch_resource(p["candidate"], tmp_path, "cand", reference_host="cdn.example.test")
    assert seen_requests[0]["sni"] == "cdn.example.test"
    assert obs["tls_verified"] is True
    assert obs["certificate_sha256"] == hashlib.sha256(der).hexdigest()
    assert obs["certificate_san"] == ["cdn.example.test"]
    assert obs["characteristic_headers"]["etag"] == '"abc123"'
    assert obs["characteristic_headers"]["x-oss-request-id"] == "req-999"


def test_shared_cdn_cert_does_not_corroborate_confirmation(tmp_path) -> None:
    p = plan()
    shared_sha = "c" * 64
    ref = observed(p["reference"], "192.0.2.1")
    cand = observed(p["candidate"], "192.0.2.2")
    ref.update(
        tls_verified=True,
        certificate_sha256=shared_sha,
        certificate_subject={"organizationName": "Cloudflare, Inc."},
        certificate_san=["cdn.example.test"],
    )
    cand.update(
        tls_verified=True,
        certificate_sha256=shared_sha,
        certificate_subject={"organizationName": "Cloudflare, Inc."},
        certificate_san=["cdn.example.test"],
    )
    assessment = oc.compare_resources(ref, cand)
    assert "tls_match" not in assessment["matched_signals"]
    assert assessment["origin_status"] == "candidate_matched"


def test_confirmed_origin_promotes_closure_and_survives_evidence_scope(tmp_path) -> None:
    from fxapk.core.attribution import build_endpoint_attribution
    from fxapk.core.closure import ClosureConfig, close_report
    from fxapk.core.evidence_scope import project_serialized_closure
    from fxapk.core.models import Confidence, Evidence, EvidenceScope, Lead, LeadCategory
    from fxapk.report import html

    rt_ev = Evidence(source="runtime", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)
    ip_enr = {
        "ip_rdap": {
            "org": "Cloudflare, Inc.",
            "netname": "CLOUDFLARENET",
            "country": "US",
            "handle": "NET-192-0-2-0",
            "cidr": "192.0.2.0/24",
        },
        "ripestat_bgp": {
            "origin_asn": 13335,
            "asn_holder": "Cloudflare, Inc.",
            "prefix": "192.0.2.0/24",
            "upstreams": [174],
        },
        "asn": {"asn": "AS13335", "org": "Cloudflare, Inc.", "country": "US"},
        "shodan": {"org": "Cloudflare, Inc.", "asn": "AS13335", "ports": [443]},
        "source_status": {
            "ip_rdap": {"status": "hit"},
            "ripestat_bgp": {"status": "hit"},
            "asn": {"status": "hit"},
            "shodan": {"status": "hit"},
        },
    }
    ip_enr["attribution"] = build_endpoint_attribution("ip", "192.0.2.1", ip_enr)
    ip_enr["attribution"]["ips"][0]["edge_provider"] = {
        "name": "Cloudflare",
        "role": "reverse_proxy",
        "tier": "confirmed",
        "confidence": "high",
    }
    ip_enr["attribution"]["ips"][0]["hosting_provider"] = {
        "name": "Cloudflare, Inc.",
        "role": "cdn_edge",
        "facility": "SJC-Edge",
        "confidence": "high",
    }
    dom_enr: dict = {
        "runtime": {
            "observed": True,
            "target_attributed": True,
            "ips": ["192.0.2.1"],
            "ports": [443],
            "protocols": ["tcp"],
            "capture_file": "capture.pcap",
        },
        "dns": {"ips": ["192.0.2.1"]},
        "resolved_ip_enrichment": {"192.0.2.1": ip_enr},
        "source_status": {"dns": {"status": "hit"}},
    }
    dom_enr["attribution"] = build_endpoint_attribution("domain", "cdn.example.test", dom_enr)
    dom_enr["attribution"]["domain_edge_provider"] = {
        "name": "Cloudflare",
        "role": "reverse_proxy",
        "tier": "confirmed",
        "confidence": "high",
    }
    cdn_ep = Endpoint(
        value="cdn.example.test",
        kind="domain",
        is_suspicious=True,
        evidences=[rt_ev],
        enrichment=dom_enr,
    )
    cdn_lead = Lead(
        category=LeadCategory.DOMAIN,
        value="cdn.example.test",
        confidence=Confidence.HIGH,
        advice="建议调证",
        base_advice="建议调证",
        where_to_request="Cloudflare",
        evidence_to_obtain=["回源配置与租户信息"],
        source_refs=[rt_ev],
    )
    rep = Report(
        package_name="com.example.confirmed",
        meta={
            "case_id": "fixture",
            "sample_sha256": "a" * 64,
            "tool_version": "2.2.1",
            "ruleset_digest": "b" * 64,
        },
        findings=[],
        endpoints=[cdn_ep],
        leads=[cdn_lead],
        analyzer_status=[],
    )
    before_closure = close_report(rep, ClosureConfig(online=False), enrichers=())
    assert before_closure["status"] == "partial"
    assert any("origin" in g.lower() for g in before_closure["gaps"])

    p = oc.build_plan(
        "https://cdn.example.test/object",
        "https://198.51.100.99/object",
        case_id="fixture",
        source_note="confirmed-multi-signal",
    )
    der = _make_x509_der(cn="cdn.example.test", san=["cdn.example.test"], org="Acme Origin Corp")
    cert_sha = hashlib.sha256(der).hexdigest()
    ref = observed(p["reference"], "192.0.2.1")
    cand = observed(p["candidate"], "198.51.100.99")
    ref.update(
        tls_verified=True,
        certificate_sha256=cert_sha,
        certificate_subject={"organizationName": "Acme Origin Corp"},
        certificate_san=["cdn.example.test"],
        characteristic_headers={"etag": '"v42"'},
    )
    cand.update(
        tls_verified=True,
        certificate_sha256=cert_sha,
        certificate_subject={"organizationName": "Acme Origin Corp"},
        certificate_san=["cdn.example.test"],
        characteristic_headers={"etag": '"v42"'},
    )
    assessment = oc.compare_resources(ref, cand)
    assert assessment["origin_status"] == "confirmed"
    assert assessment["signal_summary"] == {
        "body_match": True,
        "tls_match": True,
        "header_or_host_match": False,
    }
    assert "body_sha256_match" in assessment["matched_signals"]
    assert "tls_cert_fingerprint_match" in assessment["matched_signals"]
    assert "header_etag_match" in assessment["matched_signals"]

    check = {
        **p,
        "status": "executed",
        "observations": {"reference": ref, "candidate": cand},
        "assessment": assessment,
        "provider_enrichment": {
            "status": "complete",
            "records": [{
                "target": "198.51.100.99",
                "enrichment": {"asn": {"asn": "AS64500", "org": "Example Hosting LLC"}},
            }],
            "coverage": {"targets": [], "source_outcomes": {"hit": 1}},
        },
    }
    check_path = tmp_path / "confirmed-origin.json"
    check_path.write_text(json.dumps(check), encoding="utf-8")

    merged = integrate_check(to_dict(rep), check, check_path)
    ref_ep = next(ep for ep in merged["endpoints"] if ep["value"] == "cdn.example.test")
    origin_block = ref_ep["enrichment"]["origin"]
    assert origin_block["status"] == "confirmed"
    assert origin_block["confirmed"] is True
    assert origin_block["ip"] == "198.51.100.99"
    assert origin_block["hosting_provider"] == "Example Hosting LLC"
    assert origin_block["check_id"] == merged["meta"]["origin_checks"][0]["check_id"]
    origin_lead = next(ld for ld in merged["leads"] if ld["value"] == "198.51.100.99")
    assert origin_lead["confidence"] == "HIGH"
    assert origin_lead["advice"] == "建议调证"
    assert origin_lead["base_advice"] == "建议调证"

    targets_by_val = {t["value"]: t for t in merged["meta"]["closure"]["targets"]}
    assert targets_by_val["cdn.example.test"]["status"] == "complete"
    assert targets_by_val["cdn.example.test"]["gaps"] == []
    # Newly admitted two-hop origin IP without direct runtime contact stays capped at partial.
    assert targets_by_val["198.51.100.99"]["status"] == "partial"
    assert "runtime_evidence" in targets_by_val["198.51.100.99"]["gaps"]
    assert merged["meta"]["closure"]["status"] == "partial"
    projected_cl = project_serialized_closure(merged)
    assert projected_cl["status"] == "partial"
    typed_merged = report_from_dict(merged)
    rendered = html.render_to_string(typed_merged)
    assert "源站已确认" in rendered
    assert "源站未确认" not in rendered

    # Full-layer close_report branch also honors pending/unverified subpoena_return_chain gate!
    from fxapk.core.subpoena_return import CHAIN_META_KEY, SCHEMA_VERSION

    gated_base = to_dict(rep)
    gated_base["meta"][CHAIN_META_KEY] = {
        "schema_version": SCHEMA_VERSION,
        "status": "unverified",
        "chain_complete": False,
        "returns": [{"return_id": "ret-pending-1", "locally_verified": False}],
    }
    gated_merged = integrate_check(gated_base, check, check_path)
    assert gated_merged["meta"]["closure"]["status"] == "partial"
    assert gated_merged["meta"]["closure"]["subpoena_return_reassessment_required"] is True


@pytest.mark.wallclock
def test_slow_response_headers_obey_total_deadline(tmp_path, monkeypatch):
    import socket
    import threading
    import time
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(2)
    port = listener.getsockname()[1]
    def serve():
        try:
            client, _ = listener.accept()
            with client:
                client.recv(4096)
                for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 80:
                    client.sendall(bytes([byte]))
                    time.sleep(0.01)
        except OSError:
            pass
        finally:
            listener.close()
    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    monkeypatch.setattr(oc, "TIMEOUT", 0.15)
    monkeypatch.setattr(oc, "_resolve", lambda _: "127.0.0.1")
    started = time.monotonic()
    result = oc.fetch_resource(oc._url(f"http://example.test:{port}/a"), tmp_path, "slow")
    elapsed = time.monotonic() - started
    worker.join(2)
    assert result["status"] == "failed"
    assert elapsed < 0.7, elapsed


def test_pinned_https_enforces_tls12_floor(monkeypatch):
    from fxapk.core import pinned_transport as pt
    context = SimpleNamespace(minimum_version=None)
    sock = SimpleNamespace(close=lambda: None, getpeername=lambda: ("192.0.2.1", 443))
    def wrap_socket(value, *, server_hostname):
        assert context.minimum_version == pt.ssl.TLSVersion.TLSv1_2
        assert value is sock and server_hostname == "origin.example.test"
        return sock
    context.wrap_socket = wrap_socket
    monkeypatch.setattr(pt.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(pt, "connect_pinned", lambda *a, **k: sock)
    connection = oc._PinnedConnection(plan()["candidate"], "192.0.2.1")
    connection.connect()
    connection.close()


def test_dual_cdn_edge_candidate_capped_not_confirmed_and_direct_ip_sni_preserved() -> None:
    import base64

    # Customer OV cert uploaded to a CDN edge must still be disqualified from TLS origin proof.
    assert oc.is_shared_cdn_or_platform_cert(
        subject_org="Acme Customer Corp",
        sans=["cdn.example.test"],
        edge_provider_observation={"name": "Cloudflare", "tier": "confirmed"},
    ) is True

    # build_plan sets sni & host_header even when BOTH IP URL and candidate_ip are passed.
    p = oc.build_plan(
        "https://cdn.example.test/object",
        "https://198.51.100.25/object",
        candidate_ip="198.51.100.25",
        case_id="fixture",
        source_note="both-ip-and-url",
    )
    assert p["candidate"]["sni"] == "cdn.example.test"
    assert p["candidate"]["host_header"] == "cdn.example.test"

    # Dual-edge CDN candidate (distinct IP, same body, same customer OV cert, same ETag,
    # plus CF-RAY response header) must NEVER confirm or candidate-match.
    der = _make_x509_der(cn="cdn.example.test", san=["cdn.example.test"], org="Acme Customer Corp")
    cert_sha = hashlib.sha256(der).hexdigest()
    cert_b64 = base64.b64encode(der).decode("ascii")
    ref = observed(p["reference"], "192.0.2.1")
    cand = observed(p["candidate"], "198.51.100.25")
    for row in (ref, cand):
        row.update(
            tls_verified=True,
            certificate_sha256=cert_sha,
            certificate_der_base64=cert_b64,
            certificate_subject={"organization": "Acme Customer Corp"},
            certificate_san=["cdn.example.test"],
            characteristic_headers={"etag": '"v42"'},
        )
    cand["response_headers"] = [["CF-RAY", "8a1234567890abcd-SJC"], ["ETag", '"v42"']]
    assessment = oc.compare_resources(ref, cand)
    assert assessment["origin_status"] == "not_confirmed"
    assert "candidate_is_cdn_edge" in assessment["reasons"]


def test_integrate_check_rejects_tampered_assessment_and_unverified_tls_der_and_respects_subpoena_gate(
    tmp_path: Path,
) -> None:
    import base64
    from fxapk.core.subpoena_return import CHAIN_META_KEY, SCHEMA_VERSION

    # 1a. Tampered assessment origin_status="confirmed" on a single-signal receipt raises ValueError.
    check_tampered, _ = receipt(tmp_path)
    check_tampered["assessment"]["origin_status"] = "confirmed"
    bad_path = tmp_path / "tampered-status.json"
    bad_path.write_text(json.dumps(check_tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="contradicts recomputed"):
        integrate_check(base_report(), check_tampered, bad_path)

    # 1b. Fabricated matched_signals raises ValueError.
    check_sig, _ = receipt(tmp_path)
    check_sig["assessment"]["matched_signals"] = ["body_sha256_match", "tls_cert_fingerprint_match"]
    sig_path = tmp_path / "tampered-signals.json"
    sig_path.write_text(json.dumps(check_sig), encoding="utf-8")
    with pytest.raises(ValueError, match="matched_signals"):
        integrate_check(base_report(), check_sig, sig_path)

    # 1c. Forged certificate_subject without matching DER never populates enrichment["tls"];
    # valid DER re-derives X.509 fields instead of trusting raw JSON certificate_subject.
    p = oc.build_plan(
        "https://cdn.example.test/object",
        "https://198.51.100.99/object",
        case_id="fixture",
        source_note="der-verify",
    )
    real_der = _make_x509_der(cn="cdn.example.test", san=["cdn.example.test"], org="Real Origin Corp")
    real_sha = hashlib.sha256(real_der).hexdigest()
    real_b64 = base64.b64encode(real_der).decode("ascii")

    ref_no_der = observed(p["reference"], "192.0.2.1")
    cand_no_der = observed(p["candidate"], "198.51.100.99")
    cand_no_der.update(
        tls_verified=True,
        certificate_sha256=real_sha,
        certificate_subject={"organization": "Forged Without DER Corp"},
        certificate_san=["cdn.example.test"],
    )
    check_no_der = {
        **p,
        "status": "executed",
        "observations": {"reference": ref_no_der, "candidate": cand_no_der},
        "assessment": oc.compare_resources(ref_no_der, cand_no_der),
    }
    no_der_path = tmp_path / "no-der.json"
    no_der_path.write_text(json.dumps(check_no_der), encoding="utf-8")
    merged_no_der = integrate_check(base_report(), check_no_der, no_der_path)
    cand_ep_no_der = next(ep for ep in merged_no_der["endpoints"] if ep["value"] == "198.51.100.99")
    assert "tls" not in cand_ep_no_der["enrichment"]

    # Valid DER with tampered JSON certificate_subject -> re-derived subject is "Real Origin Corp".
    ref_with_der = observed(p["reference"], "192.0.2.1")
    cand_with_der = observed(p["candidate"], "198.51.100.99")
    for row in (ref_with_der, cand_with_der):
        row.update(
            tls_verified=True,
            certificate_sha256=real_sha,
            certificate_der_base64=real_b64,
            certificate_subject={"organization": "Tampered JSON Org"},
            certificate_san=["cdn.example.test"],
            characteristic_headers={"etag": '"v99"'},
        )
    check_with_der = {
        **p,
        "status": "executed",
        "observations": {"reference": ref_with_der, "candidate": cand_with_der},
        "assessment": oc.compare_resources(ref_with_der, cand_with_der),
    }
    der_path = tmp_path / "with-der.json"
    der_path.write_text(json.dumps(check_with_der), encoding="utf-8")
    merged_der = integrate_check(base_report(), check_with_der, der_path)
    cand_ep_der = next(ep for ep in merged_der["endpoints"] if ep["value"] == "198.51.100.99")
    assert cand_ep_der["enrichment"]["tls"]["certificate_subject"]["organization"] == "Real Origin Corp"

    # 1d. Origin confirmation MUST NOT bypass an unverified/pending subpoena_return_chain gate
    # (minimal fallback closure branch).
    rep_with_subpoena = base_report()
    rep_with_subpoena["meta"]["sample_sha256"] = "a" * 64
    rep_with_subpoena["meta"]["closure"] = {
        "schema_version": "1.0",
        "status": "partial",
        "targets": [
            {
                "kind": "domain",
                "value": "cdn.example.test",
                "status": "partial",
                "gaps": ["origin"],
                "origin": {"required": True, "status": "missing"},
            }
        ],
        "gaps": ["cdn.example.test: Origin is missing"],
        "next_actions": [],
    }
    rep_with_subpoena["meta"][CHAIN_META_KEY] = {
        "schema_version": SCHEMA_VERSION,
        "status": "unverified",
        "chain_complete": False,
        "returns": [{"return_id": "ret-unverified", "locally_verified": False}],
    }
    merged_gated = integrate_check(rep_with_subpoena, check_with_der, der_path)
    assert merged_gated["meta"]["closure"]["status"] == "partial"
    assert merged_gated["meta"]["closure"]["subpoena_return_reassessment_required"] is True


def test_fetch_resource_rejects_invalid_label_and_writes_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fetch_resource 必须在任何网络或写盘前拒绝非法 label，并用原子创建防止覆盖已有文件。"""
    def _forbid_resolve(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("network resolution must not run for invalid label")

    monkeypatch.setattr(oc, "_resolve", _forbid_resolve)
    req = oc._url("http://origin-label.example.test/a")
    for bad in ("", "../escape", "sub/name", "sub\\name", ".hidden", "a..b", "x" * 65, "bad label"):
        with pytest.raises(ValueError, match="invalid_label"):
            oc.fetch_resource(req, tmp_path, bad)
    assert list(tmp_path.iterdir()) == []

    # 已有同名 .body 时 atomic_create_bytes 返回 False -> 不覆盖且返回 failed/FileExistsError。
    existing = tmp_path / "cand.body"
    existing.write_bytes(b"original")

    class _FakeResp:
        status = 200

        def getheaders(self):  # noqa: ANN202
            return [("Content-Length", "3")]

        def read1(self, n: int) -> bytes:
            if not getattr(self, "_done", False):
                self._done = True
                return b"new"
            return b""

        def getheader(self, name: str):  # noqa: ANN202
            return "3" if name.lower() == "content-length" else None

    class _FakeConn:
        peer_ip = "198.51.100.10"

        def __init__(self, *_a, **_k) -> None:  # noqa: ANN002, ANN003
            pass

        def request(self, *_a, **_k) -> None:  # noqa: ANN002, ANN003
            pass

        def getresponse(self) -> _FakeResp:
            return _FakeResp()

        def close(self) -> None:
            pass

    monkeypatch.setattr(oc, "_resolve", lambda _r: ["198.51.100.10"])
    monkeypatch.setattr(oc, "_PinnedConnection", _FakeConn)
    with pytest.raises(FileExistsError, match="artifact_exists"):
        oc.fetch_resource(req, tmp_path, "cand")
    assert existing.read_bytes() == b"original"


def test_a14_shared_lead_unseal_provider_hit_and_tls_status() -> None:
    """验证 A14：非 hit 载荷忽略、TLS 写入标 hit、非 confirmed 不标 verified、共用 helper 幂等替换并清空全部降级。"""
    from fxapk.core.models import EvidenceScope, Lead, LeadCategory, advice_is_consistent
    from fxapk.core.origin_projection import (
        _merge_verified_tls_enrichment,
        _provider_from_enrichment,
        promote_verified_downstream_lead,
    )
    from fxapk.core.subpoena_return import _upsert_subpoena_endpoint, _upsert_subpoena_lead

    # 1) _provider_from_enrichment 走 provider_payload_if_hit
    stale_enr = {
        "asn": {"org": "Stale ASN"},
        "ip_rdap": {"org": "Stale RDAP"},
        "source_status": {"asn": {"status": "failed"}, "ip_rdap": {"status": "no_record"}},
    }
    assert _provider_from_enrichment(stale_enr) is None
    stale_enr["source_status"]["ip_rdap"] = {"status": "hit"}
    assert _provider_from_enrichment(stale_enr) == "Stale RDAP"

    # 2) _merge_verified_tls_enrichment 写 source_status["tls"] = {"status": "hit"} 并替换陈旧非 hit TLS
    tls_enr: dict = {
        "tls": {"tls_verified": True, "certificate_sha256": "0" * 64},
        "source_status": {"tls": {"status": "failed"}},
    }
    _merge_verified_tls_enrichment(tls_enr, {"tls_verified": True, "certificate_sha256": "1" * 64})
    assert tls_enr["source_status"]["tls"] == {"status": "hit"}
    assert tls_enr["tls"]["certificate_sha256"] == "1" * 64

    # 3) 共用 helper：拒绝未验证/非 64 位摘要引用
    unverified_ref = {
        "source": "origin-check",
        "location": "origin-check.json#sha256=" + "a" * 64,
        "scope": EvidenceScope.BATCH_REFERENCE.value,
        "provenance": {},
    }
    with pytest.raises(ValueError, match="Refusing to promote"):
        promote_verified_downstream_lead({"category": "IP", "value": "198.51.100.55"}, unverified_ref)

    # 4) 共用 helper：原地替换重复 (source, location) 并解封全部 5 类降级原因
    cid = "a" * 64
    loc = f"origin-check.json#sha256={cid}"
    verified_ref = {
        "source": "origin-check",
        "location": loc,
        "scope": EvidenceScope.CASE_EVIDENCE.value,
        "provenance": {"verified": True, "check_id": cid},
    }
    lead_dict: dict = {
        "category": "IP",
        "value": "198.51.100.55",
        "confidence": "LOW",
        "advice": "待核",
        "base_advice": None,
        "downgrades": {
            "source_tier": "n1",
            "repack_identity": "n2",
            "evidence_scope": "n3",
            "evidence_admission": "n4",
            "sni_masquerade": "n5",
        },
        "source_refs": [
            {"source": "origin-check", "location": loc, "scope": "batch_reference", "provenance": {}},
            {"source": "origin-check", "location": loc, "scope": "batch_reference", "provenance": {}},
        ],
    }
    promote_verified_downstream_lead(lead_dict, verified_ref)
    promote_verified_downstream_lead(lead_dict, verified_ref)
    assert len(lead_dict["source_refs"]) == 1
    assert lead_dict["source_refs"][0]["provenance"] == {"verified": True, "check_id": cid}
    assert lead_dict["downgrades"] == {}
    assert lead_dict["base_advice"] == "建议调证"
    assert lead_dict["advice"] == "建议调证"
    assert lead_dict["confidence"] == "HIGH"
    assert lead_dict["is_c2"] is True
    assert advice_is_consistent(
        Lead(
            category=LeadCategory.IP,
            value=lead_dict["value"],
            advice=lead_dict["advice"],
            base_advice=lead_dict["base_advice"],
            downgrades=lead_dict["downgrades"],
        )
    )

    # 5) subpoena_return._upsert_subpoena_endpoint / _upsert_subpoena_lead 共享幂等替换与解封
    claims = "b" * 64
    ret_ref = {
        "source": "subpoena-return",
        "location": "subpoena_return:ret-9",
        "scope": EvidenceScope.CASE_EVIDENCE.value,
        "provenance": {"verified": True, "return_id": "ret-9", "claims_sha256": claims},
    }
    endpoints: list[dict] = [
        {"kind": "ip", "value": "198.51.100.56", "evidences": [dict(ret_ref, provenance={})], "enrichment": {}}
    ]
    _upsert_subpoena_endpoint(endpoints, kind="ip", value="198.51.100.56", evidence_dict=ret_ref)
    assert len(endpoints[0]["evidences"]) == 1
    assert endpoints[0]["evidences"][0]["provenance"]["verified"] is True

    leads: list[dict] = [
        {
            "category": "IP",
            "value": "198.51.100.56",
            "confidence": "LOW",
            "advice": "待核",
            "base_advice": "待核",
            "downgrades": {"evidence_scope": "old", "source_tier": "old"},
            "source_refs": [dict(ret_ref, provenance={})],
        }
    ]
    _upsert_subpoena_lead(
        leads,
        kind="ip",
        value="198.51.100.56",
        where_to_request="Example Host",
        evidence_to_obtain=["logs"],
        reason="verified return",
        evidence_dict=ret_ref,
    )
    assert len(leads[0]["source_refs"]) == 1
    assert leads[0]["downgrades"] == {}
    assert leads[0]["advice"] == "建议调证"


def test_a14_atomic_promotion_and_legacy_confirmed_replay_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """一致性断言失败时 source_refs 不得被修改；重放旧版 confirmed 回执须升级引用、解封降级并保持幂等。"""
    import fxapk.core.origin_projection as op_mod

    cid = "c" * 64
    loc = f"origin-check.json#sha256={cid}"
    orig_refs = [{"source": "origin-check", "location": loc, "scope": "case_evidence", "provenance": {}}]
    bad_lead = {
        "category": "IP",
        "value": "198.51.100.57",
        "advice": "待核",
        "downgrades": {"sni_masquerade": "old"},
        "source_refs": list(orig_refs),
    }
    good_ref = {
        "source": "origin-check",
        "location": loc,
        "scope": "case_evidence",
        "provenance": {"verified": True, "check_id": cid},
    }
    monkeypatch.setattr(op_mod, "advice_is_consistent", lambda _lead: False)
    with pytest.raises(AssertionError):
        op_mod.promote_verified_downstream_lead(bad_lead, good_ref)
    assert bad_lead["source_refs"] == orig_refs
    assert bad_lead["downgrades"] == {"sni_masquerade": "old"}
    monkeypatch.undo()

    # Legacy confirmed replay upgrade
    p = oc.build_plan("https://cdn.example.test/object", "https://198.51.100.58/object", case_id="fixture", source_note="replay")
    der = _make_x509_der(cn="cdn.example.test", san=["cdn.example.test"], org="Acme Origin Corp")
    cert_sha = hashlib.sha256(der).hexdigest()
    ref = observed(p["reference"], "192.0.2.1")
    cand = observed(p["candidate"], "198.51.100.58")
    for obs in (ref, cand):
        obs.update(
            tls_verified=True,
            certificate_sha256=cert_sha,
            certificate_subject={"organizationName": "Acme Origin Corp"},
            certificate_san=["cdn.example.test"],
        )
    check = {**p, "status": "executed", "observations": {"reference": ref, "candidate": cand}, "assessment": oc.compare_resources(ref, cand)}
    assert check["assessment"]["origin_status"] == "confirmed"
    cpath = tmp_path / "legacy-confirmed.json"
    cpath.write_text(json.dumps(check), encoding="utf-8")
    digest = hashlib.sha256(cpath.read_bytes()).hexdigest()
    cloc = f"origin-check.json#sha256={digest}"
    legacy_report = base_report()
    legacy_report["meta"]["case_id"] = "fixture"
    legacy_report["endpoints"] = [
        {"kind": "domain", "value": "cdn.example.test", "evidences": [], "enrichment": {}},
        {
            "kind": "ip",
            "value": "198.51.100.58",
            "evidences": [{"source": "origin-check", "location": cloc, "scope": "case_evidence", "snippet": "legacy", "provenance": {}}],
            "enrichment": {"origin_checks": [{"check_id": digest, "origin_status": "confirmed", "target": "198.51.100.58"}]},
        },
    ]
    legacy_report["leads"] = [
        {
            "category": "IP",
            "value": "198.51.100.58",
            "confidence": "LOW",
            "advice": "待核",
            "base_advice": "待核",
            "downgrades": {"sni_masquerade": "legacy-mask"},
            "source_refs": [{"source": "origin-check", "location": cloc, "scope": "case_evidence", "snippet": "legacy", "provenance": {}}],
        }
    ]
    legacy_report["meta"]["origin_checks"] = [{"check_id": digest, "origin_status": "confirmed", "target": "198.51.100.58"}]

    upgraded = integrate_check(legacy_report, check, cpath)
    up_ep = next(ep for ep in upgraded["endpoints"] if ep["value"] == "198.51.100.58")
    up_lead = next(ld for ld in upgraded["leads"] if ld["value"] == "198.51.100.58")
    assert len(up_ep["evidences"]) == 1 and up_ep["evidences"][0]["provenance"] == {"verified": True, "check_id": digest}
    assert len(up_lead["source_refs"]) == 1 and up_lead["source_refs"][0]["provenance"] == {"verified": True, "check_id": digest}
    assert up_lead["downgrades"] == {}
    assert up_lead["advice"] == "建议调证"
    assert up_lead["is_c2"] is True
    assert integrate_check(upgraded, check, cpath) == upgraded

    # Wrong 64-hex check_id or stale is_c2=False on existing confirmed ref also gets repaired on replay.
    corrupted = json.loads(json.dumps(upgraded))
    c_ep = next(ep for ep in corrupted["endpoints"] if ep["value"] == "198.51.100.58")
    c_lead = next(ld for ld in corrupted["leads"] if ld["value"] == "198.51.100.58")
    c_ep["evidences"][0]["provenance"]["check_id"] = "f" * 64
    c_lead["source_refs"][0]["provenance"]["check_id"] = "f" * 64
    c_lead["is_c2"] = False
    repaired = integrate_check(corrupted, check, cpath)
    r_ep = next(ep for ep in repaired["endpoints"] if ep["value"] == "198.51.100.58")
    r_lead = next(ld for ld in repaired["leads"] if ld["value"] == "198.51.100.58")
    assert r_ep["evidences"][0]["provenance"]["check_id"] == digest
    assert r_lead["source_refs"][0]["provenance"]["check_id"] == digest
    assert r_lead["is_c2"] is True


def test_b1_6_etag_folded_into_body_family_header_tolerance_and_direct_enrichment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B1-6: ETag/Last-Modified cannot double-count; body_match=False never confirms; headers & direct enrich."""
    import sys
    from fxapk.core import registry
    from fxapk.core.models import EnrichmentResult

    p = oc.build_plan(
        "https://cdn.example.test/asset.bin",
        "https://198.51.100.77/asset.bin",
        case_id="fixture",
        source_note="b1-6-test",
    )
    ref = observed(p["reference"], "192.0.2.1")
    cand = observed(p["candidate"], "198.51.100.77")
    for row in (ref, cand):
        row["characteristic_headers"] = {
            "etag": '"same-etag"',
            "last-modified": "Wed, 21 Oct 2026 07:28:00 GMT",
        }
    only_body_and_repr = oc.compare_resources(ref, cand)
    assert only_body_and_repr["origin_status"] == "candidate_matched"
    assert only_body_and_repr["signal_summary"] == {
        "body_match": True,
        "tls_match": False,
        "header_or_host_match": False,
    }
    assert "header_etag_match" in only_body_and_repr["matched_signals"]
    assert "header_last_modified_match" in only_body_and_repr["matched_signals"]

    # body_match=False with TLS + objstore header must NOT confirm resource origin.
    der = _make_x509_der(cn="cdn.example.test", san=["cdn.example.test"], org="Acme Origin Corp")
    cert_sha = hashlib.sha256(der).hexdigest()
    ref_diff = observed(p["reference"], "192.0.2.1")
    cand_diff = observed(p["candidate"], "198.51.100.77")
    cand_diff["body_sha256"] = "0" * 64
    for row in (ref_diff, cand_diff):
        row.update(
            tls_verified=True,
            certificate_sha256=cert_sha,
            certificate_subject={"organizationName": "Acme Origin Corp"},
            certificate_san=["cdn.example.test"],
            characteristic_headers={"etag": '"same-etag"', "x-oss-hash-crc64ecma": "123456"},
        )
    diff_res = oc.compare_resources(ref_diff, cand_diff)
    assert diff_res["origin_status"] == "candidate_matched"
    assert "header_etag_match" not in diff_res["matched_signals"]

    # Content-Length duplicate/conflict/non-numeric & Content-Encoding validation.
    assert oc.parse_content_length_headers([("Content-Length", "5"), ("Content-Length", "5")]) == (5, True)
    assert oc.parse_content_length_headers([("Content-Length", "0" * 40 + "5"), ("Content-Length", "5")]) == (5, True)
    assert oc.parse_content_length_headers([("Content-Length", "0" * 40)]) == (0, True)
    assert oc.parse_content_length_headers([("Content-Length", "1" + "0" * 32)]) == (None, False)
    assert oc.parse_content_length_headers([("Content-Length", "5, 6")]) == (None, False)
    assert oc.parse_content_length_headers([("Content-Length", "bogus")]) == (None, False)
    assert oc.parse_content_length_headers([("Content-Length", "-1")]) == (None, False)
    assert oc.is_identity_content_encoding([("Content-Encoding", "identity")]) is True
    assert oc.is_identity_content_encoding([("Content-Encoding", "gzip")]) is False

    ref_gz = observed(p["reference"], "192.0.2.1")
    ref_gz["response_headers"] = [("Content-Encoding", "gzip")]
    gz_res = oc.compare_resources(ref_gz, cand)
    assert gz_res["origin_status"] == "not_confirmed"
    assert "reference:unexpected_content_encoding" in gz_res["reasons"]

    # fetch_resource tolerates duplicate identical / non-numeric Content-Length and rejects gzip without raising.
    for idx, (hdrs, expect_complete) in enumerate(
        (
            ([("Content-Length", "5"), ("Content-Length", "5")], True),
            ([("Content-Length", "0" * 40 + "5"), ("Content-Length", "5")], True),
            ([("Content-Length", "5"), ("Content-Encoding", ""), ("Content-Encoding", "identity")], True),
            ([("Content-Length", "5"), ("Content-Length", "6")], False),
            ([("Content-Length", "abc")], False),
            ([("Content-Length", "5"), ("Content-Encoding", "gzip")], False),
        )
    ):
        class _FakeResp:
            status = 200
            _sent = False

            def getheaders(self):
                return hdrs

            def getheader(self, name, default=None):
                vals = [v for k, v in hdrs if k.lower() == name.lower()]
                return ", ".join(vals) if vals else default

            def read1(self, _n):
                if self._sent:
                    return b""
                self._sent = True
                return b"hello"

        class _FakeConn:
            peer_ip = "198.51.100.77"
            sock = None

            def __init__(self, *_a, **_kw):
                pass

            def request(self, *_a, **_kw):
                pass

            def getresponse(self):
                return _FakeResp()

            def close(self):
                pass

        monkeypatch.setattr(oc, "_resolve", lambda _r: ["198.51.100.77"])
        monkeypatch.setattr(oc, "_PinnedConnection", _FakeConn)
        fetched = oc.fetch_resource(oc._url("http://198.51.100.77/f"), tmp_path, f"hdr_{idx}")
        assert fetched["status"] == "observed"
        assert fetched["body_complete"] is expect_complete

    # enrich_origin_candidates calls core logic directly even when providers emit noisy stdout/stderr.
    class NoisyProvider:
        name = "noisy"
        active = False
        applies_to = ["domain", "ip"]
        required_env = ()

        def enrich(self, _endpoint):
            sys.stdout.write("not-json-stdout\n")
            sys.stderr.write("not-json-stderr\n")
            return EnrichmentResult(provider=self.name, ok=True, data={"ok": True})

    monkeypatch.setattr(registry, "discover_enrichers", lambda: [NoisyProvider()])
    enr_dir = tmp_path / "enr"
    enr_dir.mkdir()
    check_obj, _ = receipt(enr_dir)
    enriched = oe.enrich_origin_candidates(check_obj, enr_dir, "noisy")
    assert enriched["status"] == "partial"
    assert enriched["coverage"]["coverage_complete"] is True
    summary_doc = json.loads((enr_dir / "enrichment-summary.json").read_text(encoding="utf-8"))
    for key in ("coverage", "csv", "ndjson"):
        if key in summary_doc:
            assert not Path(summary_doc[key]).is_absolute()
            assert "/" not in summary_doc[key] and "\\" not in summary_doc[key]
    assert tmp_path.as_posix() not in (enr_dir / "enrichment-summary.json").read_text(encoding="utf-8")
    assert tmp_path.as_posix() not in (enr_dir / "enrichment-plan.json").read_text(encoding="utf-8")

    # Relative output directory resolves cleanly without host-path leakage or ValueError.
    rel_dir = tmp_path / "rel_enr"
    rel_dir.mkdir()
    rel_check, _ = receipt(rel_dir)
    monkeypatch.chdir(tmp_path)
    rel_enriched = oe.enrich_origin_candidates(rel_check, Path("rel_enr"), "noisy")
    assert rel_enriched["status"] == "partial"
    assert rel_enriched["coverage_relpath"].startswith("enrichment/coverage-")
    rel_summary_doc = json.loads((rel_dir / "enrichment-summary.json").read_text(encoding="utf-8"))
    assert not Path(rel_summary_doc["coverage"]).is_absolute()
