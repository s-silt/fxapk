from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile
from pathlib import Path

import pytest

from fxapk.core.fetch_correlation import _member_recipes, _urls, project


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode()


def snapshot(tmp: Path, *, redirect=False, shared=False):
    # Only offline documents are constructed. The tenant is a synthetic label in a provider URL.
    host = ".".join(("synthetic-unassigned", "s3", "amazonaws", "com"))
    store = "https://" + host + "/case-tenant/"
    api = "https://api.example.invalid/v1/bootstrap"
    if shared:
        api = "https://" + ".".join(("drive", "google", "com")) + "/public/bootstrap"
    archive = digest(b"synthetic task archive")
    target = tmp / "package-001"
    (target / "report").mkdir(parents=True)
    (tmp / "web/input").mkdir(parents=True)
    app = io.BytesIO()
    with zipfile.ZipFile(app, "w") as z:
        z.writestr("assets/config.b64", base64.b64encode(encoded({"apiEndpoint": api, "updateUrl": store+"config.json"})))
    binary = app.getvalue()
    sample = digest(binary)
    (target / "original.apk").write_bytes(binary)
    report = encoded({"analysis_status": "complete", "meta": {"online": False, "sample_sha256": sample}})
    (target / "report/original.json").write_bytes(report)
    data = encoded({"apiEndpoint": api})
    (tmp / "web/input/material-0001.json").write_bytes(data)
    urls = [(api, 200, 11), (store+"app.apk", 200, 21)]
    if redirect:
        urls.append((api, 302, 31))
    entries = [{"request": {"url": url}, "response": {"status": status}} for url, status, _ in urls]
    refs = [{"analysis_location": f"web/observed.har#/log/entries/{i}", "observation_sequences": [seq]}
            for i, (_, _, seq) in enumerate(urls)]
    har = encoded({"log": {"entries": entries}})
    (tmp / "web/input/observed.har").write_bytes(har)
    source = {"source_url": api, "complete": True, "request_association": "known",
              "size": len(data), "sha256": digest(data), "path": "materials/config"}
    package = {"sha256": sample, "size": len(binary), "source_url": urls[1][0], "path": "attachments/sample.apk",
               "complete": True, "validation": {"status": "passed"}, "request_association": "known"}
    handoff = {"state": "completed", "source_archive": {"sha256": archive, "integrity_verified": True},
               "source_manifest": {"attachments": [package]}, "har": {"path": "input/observed.har", "sha256": digest(har), "entries": refs},
               "materials": [{"source": source, "analysis_path": "input/material-0001.json",
                              "provenance": {"gaps": [], "response_observation_sequence": 11, "media_type": "application/json"}}]}
    stages = [{"id": "web", "state": "ok"}, {"id": "package-001", "state": "ok", "package_kind": "apk",
               "analysis_status": "complete", "sha256": sample, "source_member": package["path"], "json_report_sha256": digest(report)}]
    return handoff, stages, archive


@pytest.mark.parametrize("redirect,shared,kinds", [
    (False, False, {"bucket_namespace", "gateway_endpoint"}),
    (True, False, {"bucket_namespace"}),
    (False, True, {"bucket_namespace"}),
])
def test_independent_saved_sources(tmp_path, redirect, shared, kinds):
    h, stages, archive = snapshot(tmp_path, redirect=redirect, shared=shared)
    result = project(tmp_path, h, stages, {}, archive, None, time.monotonic()+10)
    assert {r["kind"] for r in result["leads"]} == kinds
    assert all(r["disposition"] == "infrastructure_lead" and r["web_source"] == "saved_web_capture" for r in result["leads"])
    assert result["runtime_observed"] is False


def test_only_member_bound_authenticated_app_recipe_can_supply_an_endpoint():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    sample = digest(b"synthetic package")
    key = hashlib.sha256(b"synthetic member key").digest()
    nonce = hashlib.sha256(b"synthetic member nonce").digest()[:12]
    url = "https://api.example.invalid/v1/config"
    cipher = AESGCM(key).encrypt(nonce, encoded({"apiEndpoint": url}), None)
    member = "assets/config.dat"
    spec = {"algo":"AES","mode":"GCM","padding":"NoPadding","key":key.hex(),"key_encoding":"hex",
            "iv_derive":"fixed","iv_value":nonce.hex(),"iv_encoding":"hex","gcm_tag_bits":128,
            "payload_encoding":"raw","match_member":member,"sample_sha256":sample}
    eligible = _member_recipes({"crypto_recipe":[spec]}, sample)
    assert set(eligible) == {member}
    assert _urls(cipher, eligible[member]) == [("decoded_config", url, "apiEndpoint")]
    assert not _urls(cipher[:-1] + bytes([cipher[-1] ^ 1]), eligible[member])
    assert _member_recipes({"crypto_recipe":[{**spec, "sample_sha256":digest(b"other")}]}, sample) == {}


def test_reference_and_changed_report(tmp_path):
    h, stages, archive = snapshot(tmp_path)
    reference = tmp_path / "package-001/original.apk"
    result = project(tmp_path, h, stages, {}, archive, reference, time.monotonic()+10)
    assert result["leads"] == [] and result["reference_sha256"] == stages[1]["sha256"]
    (tmp_path/"package-001/report/original.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="static_report_digest_mismatch"):
        project(tmp_path, h, stages, {}, archive, None, time.monotonic()+10)


def test_project_releases_reference_and_app_buffers_before_next_read(tmp_path, monkeypatch):
    import gc
    import weakref

    from fxapk.core import fetch_correlation

    class Buffer(bytes):
        pass

    class Marker:
        pass

    handoff, stages, archive = snapshot(tmp_path)
    reference = tmp_path / "package-001/original.apk"
    live = weakref.WeakSet()
    observed = []
    read = fetch_correlation.read_bytes

    def tracked(path, *args):
        if path == reference or path.name == "material-0001.json":
            if live:
                gc.collect()
            observed.append(len(live))
        data = read(path, *args)
        if path.name not in {"original.apk", "original.json"}:
            return data
        buffer = Buffer(data)
        buffer.marker = Marker()  # bytes subclasses cannot be weak-referenced directly.
        live.add(buffer.marker)
        return buffer

    monkeypatch.setattr(fetch_correlation, "read_bytes", tracked)
    result = project(tmp_path, handoff, stages, {}, archive, reference, time.monotonic()+10)
    assert result["leads"] == [] and result["reference_sha256"] == stages[1]["sha256"]
    assert observed == [0, 0, 0]  # reference, original APK, saved web response


def test_gateway_receipt_omits_raw_resource_and_member_paths(tmp_path):
    from fxapk.core.fetch_correlation import _model
    from fxapk.core.handoff_correlator import Observation

    archive = digest(b"synthetic archive")
    path = "/api/" + "synthetic-private-path-marker"
    pointer = "member/synthetic-private-pointer-marker"
    web = Observation(
        "gateway_response", "https://api.example.invalid" + path,
        digest(b"synthetic web"), archive, pointer, True, True, "dedicated",
    )
    app = Observation(
        "decoded_config", "https://api.example.invalid:443" + path,
        digest(b"synthetic app"), archive, "assets/config.json#apiEndpoint",
        True, True, "dedicated",
    )
    rows = _model().correlate([web], [app], archive)
    assert len(rows) == 1
    serialized = json.dumps(rows)
    assert path not in serialized and pointer not in serialized
    assert len(rows[0]["resource_sha256"]) == 64
    assert len(rows[0]["location_sha256"]) == 2
