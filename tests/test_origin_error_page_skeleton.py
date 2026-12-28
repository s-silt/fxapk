"""origin-check 的错误页骨架印证：只加注记，不改核验结论。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fxapk.core import origin_check as oc
from fxapk.core.closure.expansion import ERROR_PAGE_PROBE_PATH, build_origin_check_plan
from fxapk.core.models import ANALYSIS_MODE_AUTHORIZED_ACTIVE, ANALYSIS_MODE_PASSIVE
from tests.test_c3_expansion import _cdn_target
from tests.test_origin_check import observed, plan

REQ_A = {"request_target": "/fxapk-origin-check-absent?x=1", "host_header": "cdn.example.test", "host": "cdn.example.test"}
REQ_B = {"request_target": "/fxapk-origin-check-absent?x=1", "host_header": "cdn.example.test:8443",
         "host": "192.0.2.2", "connect_ip": "192.0.2.2"}
PAGE = ("<html><head><title>出错了</title></head><body><div class='err-box'><h1>页面不存在</h1>"
        "<p>请求 {path} 在 {host} 上未找到。</p><p>编号 {rid}，时间 {ts}</p>"
        "<p>客服中心为您提供七乘二十四小时在线服务，请返回首页重新选择需要办理的业务。</p></div></body></html>")
NGINX_404 = (b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
             b"<hr><center>nginx/1.24.0</center>\r\n</body>\r\n</html>\r\n")


def _pair(**candidate: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    p = plan()
    ref, cand = observed(p["reference"], "192.0.2.1"), observed(p["candidate"], "192.0.2.2")
    for row in (ref, cand):
        row.update(http_status=404, error_page_skeleton_sha256="a" * 64, error_page_generic=False)
    cand.update(candidate)
    return ref, cand


def test_skeleton_ignores_request_echo_and_dynamic_tokens() -> None:
    a = PAGE.format(path="/fxapk-origin-check-absent", host="cdn.example.test",
                    rid="5f3a9c0e1b2d4f60a1b2c3d4e5f60718", ts="2026-12-27 10:11:12")
    b = PAGE.format(path="/fxapk-origin-check-absent", host="cdn.example.test:8443",
                    rid="00112233445566778899aabbccddeeff", ts="2026-12-28 23:59:01")
    first, second = oc.error_page_skeleton(a.encode(), REQ_A), oc.error_page_skeleton(b.encode(), REQ_B)
    assert first is not None and second is not None
    assert first == second
    digest, generic = first
    assert len(digest) == 64 and digest == digest.lower() and set(digest) <= set("0123456789abcdef")
    assert generic is False
    other = oc.error_page_skeleton(a.replace("页面不存在", "服务器开小差了").encode(), REQ_A)
    assert other is not None and other[0] != digest


def test_stock_default_pages_and_tiny_bodies_are_flagged_generic() -> None:
    for body in (NGINX_404, b"404 page not found\n"):
        result = oc.error_page_skeleton(body, REQ_A)
        assert result is not None and result[1] is True
    assert oc.error_page_skeleton(b"", REQ_A) is None
    assert oc.error_page_skeleton(b"x" * (oc.ERROR_PAGE_SKELETON_MAX_BYTES + 1), REQ_A) is None


def test_matching_error_pages_are_annotated_without_changing_the_verdict() -> None:
    result = oc.compare_resources(*_pair())
    assert result["status"] == "inconclusive"
    assert result["origin_status"] == "not_confirmed"
    assert result["error_page"] == {"http_status": 404, "skeleton_match": True, "generic_default_page": False,
                                    "corroboration_only": True, "reason": "error_page_skeleton_match"}
    assert "error_page_skeleton_match" in result["reasons"]
    assert "reference:requires_nonempty_200_response" in result["reasons"]


@pytest.mark.parametrize(("case", "reason", "match", "generic"), [
    ("candidate_generic", "error_page_skeleton_match_generic_page", True, True),
    ("reference_unmarked", "error_page_skeleton_match_generic_page", True, True),
    ("digest_differs", "error_page_skeleton_differs", False, False),
])
def test_generic_or_differing_error_pages_get_their_own_reason(case: str, reason: str, match: bool, generic: bool) -> None:
    ref, cand = _pair()
    if case == "candidate_generic":
        cand["error_page_generic"] = True
    elif case == "reference_unmarked":
        del ref["error_page_generic"]
    else:
        cand["error_page_skeleton_sha256"] = "b" * 64
    result = oc.compare_resources(ref, cand)
    assert (result["status"], result["origin_status"]) == ("inconclusive", "not_confirmed")
    assert result["error_page"]["reason"] == reason
    assert result["error_page"]["skeleton_match"] is match
    assert result["error_page"]["generic_default_page"] is generic
    assert reason in result["reasons"]


@pytest.mark.parametrize("case", [
    "status_differs", "same_ip", "edge_candidate", "missing_digest", "bad_digest", "incomplete_body", "both_200",
])
def test_no_annotation_without_a_comparable_independent_pair(case: str) -> None:
    ref, cand = _pair()
    if case == "status_differs":
        cand["http_status"] = 403
    elif case == "same_ip":
        cand["connected_ip"] = ref["connected_ip"]
    elif case == "edge_candidate":
        cand["edge_provider_observation"] = {"name": "Cloudflare", "tier": "confirmed"}
    elif case == "missing_digest":
        del cand["error_page_skeleton_sha256"]
    elif case == "bad_digest":
        cand["error_page_skeleton_sha256"] = "A" * 63
    elif case == "incomplete_body":
        cand["body_complete"] = False
    else:
        ref["http_status"] = cand["http_status"] = 200
    result = oc.compare_resources(ref, cand)
    assert "error_page" not in result
    assert result["origin_status"] != "confirmed"
    if case == "both_200":
        assert (result["status"], result["origin_status"]) == ("resource_match", "candidate_matched")


def _fetch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int, body: bytes, declared: int | None) -> dict[str, Any]:
    class FakeResp:
        def __init__(self) -> None:
            self.status = status
            self._done = False

        def getheaders(self) -> list[tuple[str, str]]:
            length = len(body) if declared is None else declared
            return [("Content-Type", "text/html"), ("Content-Length", str(length))]

        def getheader(self, _name: str) -> None:
            return None

        def read1(self, n: int) -> bytes:
            if self._done:
                return b""
            self._done = True
            return body[:n]

    class FakeConn:
        def __init__(self, request: dict, address: str) -> None:
            self.sock = None

        def request(self, *args: Any, **kwargs: Any) -> None:
            pass

        def getresponse(self) -> FakeResp:
            return FakeResp()

        def close(self) -> None:
            pass

    monkeypatch.setattr(oc, "_resolve", lambda _: "198.51.100.25")
    monkeypatch.setattr(oc, "_PinnedConnection", FakeConn)
    p = oc.build_plan("https://cdn.example.test/x", "https://origin.example.test/x",
                      case_id="fixture", source_note="synthetic")
    return oc.fetch_resource(p["candidate"], tmp_path, "cand")


def test_fetch_resource_records_the_skeleton_only_for_complete_error_responses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ok = _fetch(tmp_path / "a", monkeypatch, 404, NGINX_404, None)
    assert ok["status"] == "observed" and ok["body_complete"] is True
    assert len(ok["error_page_skeleton_sha256"]) == 64
    assert isinstance(ok["error_page_generic"], bool)
    page = _fetch(tmp_path / "b", monkeypatch, 200, b"synthetic object", None)
    assert "error_page_skeleton_sha256" not in page and "error_page_generic" not in page
    short = _fetch(tmp_path / "c", monkeypatch, 404, NGINX_404, len(NGINX_404) + 10)
    assert short["body_complete"] is False
    assert "error_page_skeleton_sha256" not in short and "error_page_generic" not in short


def test_origin_check_plan_lists_the_error_page_probe_only_when_authorized() -> None:
    targets = [_cdn_target(historical_resolution_targets={"targets": [{"value": "203.0.113.8"}]})]
    (active,) = build_origin_check_plan(targets, [], mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE)["entries"]
    assert active["checks"][-2:] == ["favicon_body_sha256", "error_page_skeleton_sha256"]
    assert any(ERROR_PAGE_PROBE_PATH in command for command in active["commands"])
    (passive,) = build_origin_check_plan(targets, [], mode=ANALYSIS_MODE_PASSIVE)["entries"]
    assert "error_page_skeleton_sha256" not in passive["checks"]
    assert not any(ERROR_PAGE_PROBE_PATH in command for command in passive["commands"])

