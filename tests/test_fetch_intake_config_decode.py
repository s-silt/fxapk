"""Pure-offline same-archive config decoding in fetch_intake and control-chain assembly (NX-2A).

Verifies:
- Only preexisting authorized bounded bytes from the verified same archive are read.
- Explicit matched recipes (respecting NX-1 eligibility gates) decode without active network.
- source_archive_sha256, recipe_id, decode_chain, runtime_observed=False and redaction are preserved.
- Secrets (keys, IVs, AAD, URL credentials/queries, raw plaintext) never leak to artifacts/chains/receipts.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import inspect
import io
import json
import shutil
import socket
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.config.chain import build_control_chains
from fxapk.config.models import DecodeBudget
from fxapk.core import fetch_intake
from fxapk.core.offline_review.runner import write_json

_KEY = "0123456789abcdef0123456789abcdef"
_IV = "fedcba9876543210"
_GCM_KEY = "abcdef0123456789"
_GCM_NONCE = "nonce1234567"
_GCM_AAD = "cfg-aad-header-v1"
_PLAINTEXT_SECRET = "PLAINTEXT_SECRET_TOKEN_NEVER_LEAK"
_URL_USER = "cfguser"
_URL_PASS = "URL_PASS_NEVER_LEAK"
_URL_QUERY_SECRET = "URL_QUERY_TOKEN_NEVER_LEAK"
_URL_FRAG_SECRET = "URL_FRAG_NEVER_LEAK"
_CONFIG_PAYLOAD = json.dumps(
    {
        "domains": ["api.example.test", "backup.example.test"],
        "internal_secret": _PLAINTEXT_SECRET,
    }
).encode("utf-8")


def _aes_cbc_base64(plaintext: bytes, *, key: str = _KEY, iv: str = _IV) -> bytes:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    pad = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad]) * pad
    enc = Cipher(algorithms.AES(key.encode("utf-8")), modes.CBC(iv.encode("utf-8"))).encryptor()
    ct = enc.update(padded) + enc.finalize()
    return base64.b64encode(ct)


def _aes_gcm_raw(
    plaintext: bytes,
    *,
    key: str = _GCM_KEY,
    nonce: str = _GCM_NONCE,
    aad: str | None = _GCM_AAD,
) -> bytes:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key.encode("utf-8")).encrypt(
        nonce.encode("utf-8"),
        plaintext,
        aad.encode("utf-8") if aad is not None else None,
    )


def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("active network access is forbidden during pure offline intake")

    monkeypatch.setattr("fxapk.config.fetch.fetch_config_object", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)


def _build_intake_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    extra_members: dict[str, bytes] | None = None,
    extra_attachments: list[dict[str, Any]] | None = None,
    manifest_files: list[dict[str, Any]] | None = None,
    manifest_extra: dict[str, Any] | None = None,
    apk_reports: dict[str, dict[str, Any]] | None = None,
    packages: list[dict[str, Any]] | None = None,
    integrity_verified: bool = True,
) -> tuple[Path, str, list[dict[str, Any]]]:
    default_apk = b"synthetic-apk-package-bytes"
    default_sha = hashlib.sha256(default_apk).hexdigest()
    package_blobs: dict[str, bytes] = {}
    if packages is None:
        packages = [
            {
                "kind": "package",
                "package_kind": "apk",
                "path": "attachments/original.apk",
                "sha256": default_sha,
                "size": len(default_apk),
                "complete": True,
                "validation": {"status": "passed", "reason_code": None},
            }
        ]
        package_blobs["attachments/original.apk"] = default_apk
    else:
        for idx, pkg in enumerate(packages, 1):
            blob = f"synthetic-apk-{idx}".encode("utf-8")
            pkg.setdefault("sha256", hashlib.sha256(blob).hexdigest())
            pkg.setdefault("size", len(blob))
            package_blobs[pkg["path"]] = blob

    archive = tmp_path / "source.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for path, data in package_blobs.items():
            bundle.writestr(path, data)
        for path, data in (extra_members or {}).items():
            bundle.writestr(path, data)

    source_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)
    manifest: dict[str, Any] = {
        "attachments": [*packages, *(extra_attachments or [])],
        "external_packages": [],
    }
    if manifest_files is not None:
        manifest["files"] = manifest_files
    if manifest_extra:
        manifest.update(manifest_extra)

    progress_events: list[dict[str, Any]] = []
    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

    def _fake_process(command: list[str], prefix: Path, deadline: float, **_kwargs: Any) -> dict[str, Any]:
        out = Path(command[command.index("--out") + 1])
        out.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive, out / "source.zip")
            (out / "report").mkdir()
            write_json(out / "report/input.json", {"analysis_status": "complete", "meta": {"online": False}})
            write_json(
                out / "analysis.json",
                {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "source_archive": {"sha256": source_sha, "integrity_verified": integrity_verified},
                    "source_manifest": manifest,
                    "analysis": {
                        "state": "completed",
                        "reason_code": None,
                        "report": {
                            "sha256": fetch_intake.file_hash(out / "report/input.json", 100000),
                            "load_errors": [],
                        },
                    },
                },
            )
        else:
            assert "analyze" in command and "--offline" in command
            sample_path = Path(command[command.index("analyze") + 1])
            sample_sha = hashlib.sha256(sample_path.read_bytes()).hexdigest()
            custom = (apk_reports or {}).get(sample_sha) or (apk_reports or {}).get("default") or {}
            meta = {"sample_sha256": sample_sha, "online": False, **custom.get("meta", {})}
            report = {
                "schema_version": "1.3",
                "package_name": custom.get("package_name", "com.example.synthetic"),
                "meta": meta,
                "leads": custom.get("leads", []),
                "endpoints": custom.get("endpoints", []),
                "findings": [],
                "analyzer_status": [],
                "analysis_status": custom.get("analysis_status", "complete"),
            }
            write_json(out / "original.json", report)
            (out / "original.html").write_text("synthetic report", encoding="utf-8")
        return {
            "state": "ok",
            "reason_codes": [],
            "returncode": 0,
            "timed_out": False,
            "process_tree_complete": True,
        }

    monkeypatch.setattr(fetch_intake, "_process", _fake_process)
    return archive, source_sha, progress_events


def test_offline_intake_decodes_same_archive_blob_with_matched_recipe_and_redacts_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(gzip.compress(_CONFIG_PAYLOAD, mtime=0))
    blob_sha = hashlib.sha256(blob).hexdigest()
    raw_url = f"https://{_URL_USER}:{_URL_PASS}@cfg.example.test/app/domain.dat?token={_URL_QUERY_SECRET}#{_URL_FRAG_SECRET}"
    apk_report = {
        "meta": {
            "crypto_recipe": {
                "recipe_id": "cfg-aes-cbc-v1",
                "algo": "AES",
                "mode": "CBC",
                "padding": "Pkcs7",
                "key": _KEY,
                "key_encoding": "utf8",
                "iv_derive": "fixed",
                "iv_value": _IV,
                "payload_encoding": "base64",
                "origin": "cryptojs",
                "source": "assets/app-service.js",
            }
        },
        "leads": [
            {"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/app/domain.dat"},
        ],
        "endpoints": [
            {
                "kind": "domain",
                "value": "api.example.test",
                "enrichment": {
                    "attribution": {
                        "ips": [
                            {
                                "ip": "198.51.100.7",  # leak-scan: allow RFC 5737 documentation IP
                                "country": "US",
                                "origin_network": {"asn": 64512, "name": "ExampleNet"},
                                "hosting_provider": {"category": "idc", "name": "ExampleIDC"},
                                "edge_provider": {"tier": None},
                            }
                        ]
                    }
                },
            }
        ],
    }
    archive, source_sha, progress_events = _build_intake_fixture(
        tmp_path,
        monkeypatch,
        extra_members={"attachments/domain.dat": blob},
        extra_attachments=[
            {
                "kind": "config",
                "path": "attachments/domain.dat",
                "sha256": blob_sha,
                "size": len(blob),
                "complete": True,
                "authorized": True,
                "source_url": raw_url,
                "validation": {"status": "passed"},
            }
        ],
        apk_reports={"default": apk_report},
    )

    out_dir = tmp_path / "out"
    receipt = fetch_intake.run(archive, out_dir, progress=progress_events.append)

    assert receipt["state"] == "ok"
    assert receipt["online"] is False
    # Existing stage indices 0..3 remain intact for compatibility.
    assert [stage["id"] for stage in receipt["stages"][:4]] == [
        "web", "packages", "targeted_reviews", "package-001",
    ]
    cfg_stage = receipt["stages"][4]
    assert cfg_stage["id"] == "config_decode"
    assert cfg_stage["state"] == "ok"
    assert cfg_stage["source_archive_sha256"] == source_sha
    assert cfg_stage["runtime_observed"] is False
    assert cfg_stage["report_path"] == "config-decode/results.json"
    assert cfg_stage["decoded_count"] == 1
    assert cfg_stage["control_chain_count"] == 1

    results_text = (out_dir / "config-decode" / "results.json").read_text(encoding="utf-8")
    intake_text = (out_dir / "intake.json").read_text(encoding="utf-8")
    index_text = (out_dir / "index.html").read_text(encoding="utf-8")
    progress_text = json.dumps(progress_events, ensure_ascii=False)

    results = json.loads(results_text)
    assert results["online"] is False
    assert results["runtime_observed"] is False
    assert results["source_archive_sha256"] == source_sha
    assert len(results["artifacts"]) == 1
    art = results["artifacts"][0]
    assert art["source_archive_sha256"] == source_sha
    assert art["source_member"] == "attachments/domain.dat"
    assert art["source_url"] == "https://cfg.example.test/app/domain.dat?***#***"
    assert art["recipe_id"] == "cfg-aes-cbc-v1"
    assert art["decode_chain"] == ["aes", "gzip", "json"]
    assert art["runtime_observed"] is False
    assert art["domains"] == ["api.example.test", "backup.example.test"]

    assert len(results["control_chains"]) == 1
    chain = results["control_chains"][0]
    assert chain["source_archive_sha256"] == source_sha
    assert chain["source_member"] == "attachments/domain.dat"
    assert chain["source_url"] == "https://cfg.example.test/app/domain.dat?***#***"
    assert chain["recipe_id"] == "cfg-aes-cbc-v1"
    assert chain["decode_chain"] == ["aes", "gzip", "json"]
    assert chain["runtime_observed"] is False
    assert chain["crypto_recipe"]["recipe_id"] == "cfg-aes-cbc-v1"
    assert chain["crypto_recipe"]["algo"] == "AES"
    assert chain["crypto_recipe"]["mode"] == "CBC"
    api_backend = next(b for b in chain["backends"] if b["value"] == "api.example.test")
    assert api_backend["attribution"][0]["hosting_provider"] == "ExampleIDC"

    # Zero secrets across every persisted and emitted surface.
    combined = "\n".join([results_text, intake_text, index_text, progress_text])
    for secret in (_KEY, _IV, _PLAINTEXT_SECRET, _URL_USER, _URL_PASS, _URL_QUERY_SECRET, _URL_FRAG_SECRET):
        assert secret not in combined


def test_offline_intake_gcm_authenticated_decode_and_tamper_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    good_blob = _aes_gcm_raw(_CONFIG_PAYLOAD)
    tampered_blob = good_blob[:-1] + bytes([good_blob[-1] ^ 0x01])

    archive = tmp_path / "gcm.zip"
    apk_bytes = b"synthetic-gcm-fixture-apk"
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/original.apk", apk_bytes)
        bundle.writestr("attachments/good.bin", good_blob)
        bundle.writestr("attachments/bad.bin", tampered_blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    manifest = {
        "attachments": [
            {
                "kind": "config_blob",
                "path": "attachments/good.bin",
                "sha256": hashlib.sha256(good_blob).hexdigest(),
                "size": len(good_blob),
                "complete": True,
                "validation": {"status": "passed"},
                "recipe_id": "gcm-explicit-01",
            },
            {
                "kind": "config_blob",
                "path": "attachments/bad.bin",
                "sha256": hashlib.sha256(tampered_blob).hexdigest(),
                "size": len(tampered_blob),
                "complete": True,
                "validation": {"status": "passed"},
                "recipe_id": "gcm-explicit-01",
            },
        ]
    }
    explicit_recipes = [
        {
            "recipe_id": "gcm-explicit-01",
            "sample_sha256": apk_sha,
            "algo": "AES",
            "mode": "GCM",
            "padding": "NoPadding",
            "key": _GCM_KEY,
            "key_encoding": "utf8",
            "iv_derive": "fixed",
            "iv_value": _GCM_NONCE,
            "gcm_tag_bits": 128,
            "aad": _GCM_AAD,
            "payload_encoding": "raw",
        }
    ]
    res = fetch_intake.decode_same_archive_configs(
        archive, archive_sha, manifest, {apk_sha: {"meta": {"sample_sha256": apk_sha}}},
        config_recipes=explicit_recipes,
    )
    assert res["state"] == "partial"
    assert res["runtime_observed"] is False
    by_member = {item["source_member"]: item for item in res["items"]}
    assert by_member["attachments/good.bin"]["state"] == "ok"
    assert by_member["attachments/good.bin"]["recipe_id"] == "gcm-explicit-01"
    assert by_member["attachments/good.bin"]["decode_chain"] == ["aes", "json"]
    assert by_member["attachments/bad.bin"]["state"] == "failed"
    assert by_member["attachments/bad.bin"]["decoded"] is False
    assert by_member["attachments/bad.bin"]["recipe_id"] is None

    # Archive-only control chain (source_url=None) is still constructed safely with no secrets.
    good_chain = next(c for c in res["control_chains"] if c["source_member"] == "attachments/good.bin")
    assert good_chain["source_archive_sha256"] == archive_sha
    assert good_chain["recipe_id"] == "gcm-explicit-01"
    assert good_chain["crypto_recipe"]["gcm_tag_bits"] == 128
    assert good_chain["runtime_observed"] is False
    dumped = json.dumps(res, ensure_ascii=False)
    for secret in (_GCM_KEY, _GCM_NONCE, _GCM_AAD, _PLAINTEXT_SECRET):
        assert secret not in dumped


def test_har_length_first_gap_preserves_material_and_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    # 明文 b"ok" 长度为 2；多项冲突时，按 content.size、bodySize、响应头、状态依次裁决。
    cases = [
        (False, 3, "3", 200, "unknown"),
        (3, False, "2", 200, False),
        (2, True, "3", 200, "unknown"),
        (2, 3, "2", 503, False),
        (2, -1, "3", 503, False),
        (2, -1, "2", 503, "unknown"),
        (2, -1, "2", 200, True),
    ]
    entries = [
        {
            "request": {"url": "https://config.example.test/preferences"},
            "response": {
                "status": status, "bodySize": body_size,
                "headers": [{"name": "Content-Length", "value": declared}],
                "content": {"text": "b2s=", "encoding": "base64", "size": size},
            },
        }
        for size, body_size, declared, status, _ in cases
    ]
    har = json.dumps({"log": {"entries": entries}}).encode()
    archive = tmp_path / "plain.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("plain.har", har)
    descriptor = {
        "kind": "har", "path": "plain.har", "size": len(har), "complete": True,
        "sha256": hashlib.sha256(har).hexdigest(), "validation": {"status": "passed"},
        "entries": [{"pointer": f"/log/entries/{i}"} for i in range(len(entries))],
    }
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = {"attachments": [descriptor]}
    rows = fetch_intake.decode_same_archive_configs(archive, sha, manifest, {})["items"]
    for i, (row, case) in enumerate(zip(rows, cases, strict=True)):
        complete = case[-1]
        assert row["source_entry_pointer"] == f"/log/entries/{i}"
        assert row["derived_body_sha256"] == hashlib.sha256(b"ok").hexdigest()
        assert row["material"]["received_bytes"] == 2
        assert row["material"]["complete"] == complete
        if complete is not True:
            assert row["state"] == "not_run"
            assert row["reason_codes"] == [
                "config_blob_incomplete" if complete is False else "config_blob_completeness_unknown"
            ]

    monkeypatch.setattr(fetch_intake, "MAX_CONFIG_TOTAL_BYTES", 2 * (len(entries) - 1))
    limited = fetch_intake.decode_same_archive_configs(archive, sha, manifest, {})["items"]
    assert limited[:-1] == rows[:-1]
    assert limited[-1]["reason_codes"] == ["config_blob_byte_budget"]
    assert limited[-1]["material"]["received_bytes"] is None
    # 剩一字节时，编码长度仍合规，但解出的两字节正文超限。
    monkeypatch.setattr(fetch_intake, "MAX_CONFIG_TOTAL_BYTES", 2 * (len(entries) - 1) + 1)
    measured = fetch_intake.decode_same_archive_configs(archive, sha, manifest, {})["items"]
    assert measured[:-1] == rows[:-1]
    expected = limited[-1]
    assert measured[-1] == {**expected, "material": {**expected["material"], "received_bytes": 2}}


def test_offline_intake_decodes_verified_same_archive_har_and_rejects_truncated_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    har_doc = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://cfg.example.test/v1/init.dat?sig=SECRET_SIG"},
                    "_body_truncated": False,
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Length", "value": str(len(blob))}],
                        "content": {
                            "text": base64.b64encode(blob).decode("ascii"),
                            "encoding": "base64",
                        },
                    },
                },
                {
                    "request": {"url": "https://cfg.example.test/v1/init.dat"},
                    "_body_truncated": True,
                    "response": {
                        "status": 200,
                        "content": {"text": blob.decode("ascii")},
                    },
                },
            ]
        }
    }
    har_bytes = json.dumps(har_doc).encode("utf-8")
    apk_report = {
        "meta": {
            "crypto_recipe": {
                "algo": "AES",
                "mode": "CBC",
                "padding": "Pkcs7",
                "key": _KEY,
                "key_encoding": "utf8",
                "iv_derive": "fixed",
                "iv_value": _IV,
                "payload_encoding": "base64",
                "origin": "cryptojs",
            }
        },
        "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/v1/init.dat"}],
    }
    archive, source_sha, _ = _build_intake_fixture(
        tmp_path,
        monkeypatch,
        extra_members={"web/capture.har": har_bytes},
        manifest_files=[
            {
                "path": "web/capture.har",
                "sha256": hashlib.sha256(har_bytes).hexdigest(),
                "size": len(har_bytes),
                "complete": True,
            }
        ],
        apk_reports={"default": apk_report},
    )
    out_dir = tmp_path / "out"
    receipt = fetch_intake.run(archive, out_dir)
    cfg_stage = next(row for row in receipt["stages"] if row["id"] == "config_decode")
    assert cfg_stage["state"] == "partial"

    results = json.loads((out_dir / "config-decode" / "results.json").read_text(encoding="utf-8"))
    by_pointer = {row["source_entry_pointer"]: row for row in results["items"]}
    entry0 = by_pointer["/log/entries/0"]
    entry1 = by_pointer["/log/entries/1"]
    assert entry0["source_member"] == entry1["source_member"] == "web/capture.har"
    assert entry0["source_member_sha256"] == hashlib.sha256(har_bytes).hexdigest()
    assert entry0["derived_body_sha256"] == hashlib.sha256(blob).hexdigest()
    assert entry0["state"] == "ok"
    assert entry0["source_archive_sha256"] == source_sha
    assert entry0["source_url"] == "https://cfg.example.test/v1/init.dat?***"
    assert entry0["recipe_id"].startswith("recipe:")
    assert entry0["decode_chain"] == ["aes", "json"]
    assert entry0["runtime_observed"] is False
    assert entry1["state"] == "not_run"
    assert entry1["reason_codes"] == ["config_blob_incomplete"]
    assert entry1["material"]["complete"] is False
    assert entry1["material"]["received_bytes"] is None
    assert "derived_body_sha256" not in entry1
    assert "SECRET_SIG" not in json.dumps(results, ensure_ascii=False)
    assert _KEY not in json.dumps(results, ensure_ascii=False)


def test_nx1_ineligible_java_recipe_is_never_bypassed_or_decoded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    apk_report = {
        "meta": {
            "crypto_recipe": {
                "recipe_id": "java-cipher-01",
                "algo": "AES",
                "mode": "CBC",
                "padding": "PKCS5Padding",
                "key": _KEY,
                "key_encoding": "utf8",
                "iv_derive": "fixed",
                "iv_value": _IV,
                "payload_encoding": "base64",
                "origin": "javax.crypto.Cipher",
                "source": "com/example/Net.java",
                "source_kind": "apk_source",
                "decode_eligible": False,
            }
        },
        "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/java.dat"}],
    }
    archive, source_sha, _ = _build_intake_fixture(
        tmp_path,
        monkeypatch,
        extra_members={"attachments/java.dat": blob},
        extra_attachments=[
            {
                "kind": "config",
                "path": "attachments/java.dat",
                "sha256": hashlib.sha256(blob).hexdigest(),
                "size": len(blob),
                "complete": True,
                "source_url": "https://cfg.example.test/java.dat",
                "validation": {"status": "passed"},
            }
        ],
        apk_reports={"default": apk_report},
    )
    out_dir = tmp_path / "out"
    receipt = fetch_intake.run(archive, out_dir)
    cfg_stage = next(row for row in receipt["stages"] if row["id"] == "config_decode")
    assert cfg_stage["state"] == "not_run"
    assert "recipe_not_decode_eligible" in cfg_stage["reason_codes"]
    results = json.loads((out_dir / "config-decode" / "results.json").read_text(encoding="utf-8"))
    assert results["artifacts"] == []
    assert results["control_chains"] == []
    assert results["items"][0]["source_archive_sha256"] == source_sha
    assert results["items"][0]["decoded"] is False
    assert results["items"][0]["recipe_id"] is None


def test_nx1_eligible_java_and_secondary_recipes_decode_remote_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    other_key = "synthetic-key-01"
    apk_report = {
        "meta": {
            "crypto_recipe": {
                "algo": "AES",
                "mode": "CBC",
                "padding": "Pkcs7",
                "key": other_key,
                "key_encoding": "utf8",
                "iv_derive": "fixed",
                "iv_value": _IV,
                "payload_encoding": "base64",
                "origin": "cryptojs",
                "decode_eligible": True,
                "recipes": [
                    {
                        "recipe_id": "js-primary-01",
                        "algo": "AES",
                        "mode": "CBC",
                        "padding": "Pkcs7",
                        "key": other_key,
                        "key_encoding": "utf8",
                        "iv_derive": "fixed",
                        "iv_value": _IV,
                        "payload_encoding": "base64",
                        "origin": "cryptojs",
                        "decode_eligible": True,
                    },
                    {
                        "recipe_id": "java-secondary-02",
                        "algo": "AES",
                        "mode": "CBC",
                        "padding": "PKCS5Padding",
                        "key": _KEY,
                        "key_encoding": "utf8",
                        "iv_derive": "fixed",
                        "iv_value": _IV,
                        "payload_encoding": "base64",
                        "origin": "javax.crypto.Cipher",
                        "source": "com/example/Net.java",
                        "source_kind": "apk_source",
                        "decode_eligible": True,
                    },
                ],
            }
        },
        "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/java.dat"}],
    }
    archive, _source_sha, _ = _build_intake_fixture(
        tmp_path,
        monkeypatch,
        extra_members={"attachments/java.dat": blob},
        extra_attachments=[
            {
                "kind": "config",
                "path": "attachments/java.dat",
                "sha256": hashlib.sha256(blob).hexdigest(),
                "size": len(blob),
                "complete": True,
                "source_url": "https://cfg.example.test/java.dat",
                "validation": {"status": "passed"},
            }
        ],
        apk_reports={"default": apk_report},
    )
    out_dir = tmp_path / "out"
    receipt = fetch_intake.run(archive, out_dir)
    cfg_stage = next(row for row in receipt["stages"] if row["id"] == "config_decode")
    assert cfg_stage["state"] == "ok"
    results = json.loads((out_dir / "config-decode" / "results.json").read_text(encoding="utf-8"))
    assert results["items"][0]["decoded"] is True
    assert results["items"][0]["recipe_id"] == "java-secondary-02"


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    [
        ("cross_archive", "source_archive_mismatch"),
        ("traversal", "archive_member_path_invalid"),
        ("unauthorized", "config_blob_not_authorized"),
        ("incomplete", "config_blob_incomplete"),
        ("validation_failed", "config_blob_validation_failed"),
        ("hash_mismatch", "config_blob_hash_mismatch"),
        ("over_budget", "config_blob_byte_budget"),
        ("unmatched_url", "no_matched_explicit_recipe"),
        ("missing_recipe_id", "explicit_recipe_not_found"),
    ],
)
def test_fail_closed_guards_for_same_archive_auth_integrity_budget_and_matching(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
    expected_reason: str,
) -> None:
    _forbid_network(monkeypatch)
    blob = b'{"domains":["api.example.test"]}'
    archive = tmp_path / "guard.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/cfg.dat", blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    entry: dict[str, Any] = {
        "kind": "config",
        "path": "attachments/cfg.dat",
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size": len(blob),
        "complete": True,
        "authorized": True,
        "source_url": "https://cfg.example.test/cfg.dat",
        "validation": {"status": "passed"},
    }
    budget = DecodeBudget()
    if mutation == "cross_archive":
        entry["source_archive_sha256"] = "0" * 64
    elif mutation == "traversal":
        entry["path"] = "../outside.dat"
    elif mutation == "unauthorized":
        entry["authorized"] = False
    elif mutation == "incomplete":
        entry["complete"] = False
    elif mutation == "validation_failed":
        entry["validation"] = {"status": "failed"}
    elif mutation == "hash_mismatch":
        entry["sha256"] = "f" * 64
    elif mutation == "over_budget":
        budget = DecodeBudget(max_blob_bytes=8)
    elif mutation == "unmatched_url":
        entry["source_url"] = "https://other.example.test/unrelated.dat"
    elif mutation == "missing_recipe_id":
        entry["recipe_id"] = "nonexistent-recipe-99"

    sample_sha = "a" * 64
    analyzed_reports = {
        sample_sha: {
            "meta": {
                "sample_sha256": sample_sha,
                "online": False,
                "crypto_recipe": {
                    "recipe_id": "known-recipe-01",
                    "algo": "AES",
                    "mode": "CBC",
                    "padding": "Pkcs7",
                    "key": _KEY,
                    "key_encoding": "utf8",
                    "iv_derive": "fixed",
                    "iv_value": _IV,
                    "payload_encoding": "base64",
                },
            },
            "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/cfg.dat"}],
        }
    }
    res = fetch_intake.decode_same_archive_configs(
        archive,
        archive_sha,
        {"attachments": [entry]},
        analyzed_reports,
        budget=budget,
    )
    assert res["artifacts"] == []
    assert res["control_chains"] == []
    assert res["runtime_observed"] is False
    assert expected_reason in res["items"][0]["reason_codes"]
    assert res["items"][0]["decoded"] is False


def test_ambiguous_two_apk_url_match_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    archive = tmp_path / "ambig.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/shared.dat", blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    url = "https://cfg.example.test/shared.dat"
    reports = {
        "a" * 64: {
            "meta": {
                "sample_sha256": "a" * 64,
                "online": False,
                "crypto_recipe": {
                    "recipe_id": "apk-a-recipe",
                    "algo": "AES",
                    "mode": "CBC",
                    "padding": "Pkcs7",
                    "key": _KEY,
                    "key_encoding": "utf8",
                    "iv_derive": "fixed",
                    "iv_value": _IV,
                },
            },
            "leads": [{"category": "REMOTE_CONFIG", "value": url}],
        },
        "b" * 64: {
            "meta": {
                "sample_sha256": "b" * 64,
                "online": False,
                "crypto_recipe": {
                    "recipe_id": "apk-b-recipe",
                    "algo": "AES",
                    "mode": "CBC",
                    "padding": "Pkcs7",
                    "key": "fedcba9876543210fedcba9876543210",
                    "key_encoding": "utf8",
                    "iv_derive": "fixed",
                    "iv_value": _IV,
                },
            },
            "leads": [{"category": "REMOTE_CONFIG", "value": url}],
        },
    }
    res = fetch_intake.decode_same_archive_configs(
        archive,
        archive_sha,
        {
            "attachments": [
                {
                    "kind": "config",
                    "path": "attachments/shared.dat",
                    "sha256": hashlib.sha256(blob).hexdigest(),
                    "size": len(blob),
                    "complete": True,
                    "source_url": url,
                    "validation": {"status": "passed"},
                }
            ]
        },
        reports,
    )
    assert res["state"] == "failed"
    assert res["items"][0]["reason_codes"] == ["ambiguous_recipe_match"]
    assert res["artifacts"] == []


def test_secret_bearing_recipe_id_is_replaced_by_safe_digest_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    archive = tmp_path / "secret_rid.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/cfg.dat", blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    res = fetch_intake.decode_same_archive_configs(
        archive,
        archive_sha,
        {
            "attachments": [
                {
                    "kind": "config",
                    "path": "attachments/cfg.dat",
                    "sha256": hashlib.sha256(blob).hexdigest(),
                    "size": len(blob),
                    "complete": True,
                    "source_url": "https://cfg.example.test/cfg.dat",
                    "validation": {"status": "passed"},
                }
            ]
        },
        {},
        config_recipes=[
            {
                "recipe_id": f"bad-{_KEY}",
                "algo": "AES",
                "mode": "CBC",
                "padding": "Pkcs7",
                "key": _KEY,
                "key_encoding": "utf8",
                "iv_derive": "fixed",
                "iv_value": _IV,
                "match_member": "attachments/cfg.dat",
            }
        ],
    )
    assert res["state"] == "ok"
    rid = res["artifacts"][0]["recipe_id"]
    assert rid is not None and rid.startswith("recipe:")
    assert _KEY not in json.dumps(res, ensure_ascii=False)


def test_build_control_chains_preserves_provenance_forces_runtime_false_and_strips_secrets() -> None:
    archive_sha = "c" * 64
    artifacts = [
        {
            "source_url": f"https://{_URL_USER}:{_URL_PASS}@cfg.example.test/c.dat?k={_URL_QUERY_SECRET}#{_URL_FRAG_SECRET}",
            "source_archive_sha256": archive_sha,
            "source_member": "attachments/c.dat",
            "sha256": "d" * 64,
            "decoded": True,
            "decode_chain": ["aes", "gzip", "json"],
            "recipe_id": "explicit-r1",
            "runtime_observed": True,  # Untrusted input MUST NOT flip runtime_observed to True.
            "domains": ["api.example.test"],
            "ips": [],
            "transforms": [
                {
                    "step": "aes",
                    "recipe_id": "explicit-r1",
                    "key": _KEY,
                    "iv_value": _IV,
                    "aad": _GCM_AAD,
                    "recipe_shape": {
                        "algo": "AES",
                        "mode": "GCM",
                        "padding": "nopadding",
                        "key_encoding": "utf8",
                        "iv_derive": "fixed",
                        "gcm_tag_bits": 128,
                    },
                },
                {"step": "gzip", "inputs": {}},
                {"step": "json", "inputs": {"plaintext": _PLAINTEXT_SECRET}},
            ],
            "material": {"complete": True, "secret": "MATERIAL_SECRET_NEVER_LEAK"},
        },
        {
            "source_archive_sha256": archive_sha,
            "source_member": "attachments/no-url.bin",
            "sha256": "e" * 64,
            "decoded": True,
            "decode_chain": ["json"],
            "domains": ["backup.example.test"],
            "ips": [],
        },
        {"no_source_url": True},
    ]
    recipe = {
        "algo": "AES",
        "mode": "GCM",
        "padding": "NoPadding",
        "key": _KEY,
        "key_encoding": "utf8",
        "iv_derive": "fixed",
        "iv_value": _IV,
        "aad": _GCM_AAD,
    }
    chains = build_control_chains(artifacts, recipe, [])
    assert len(chains) == 2

    first, second = chains
    assert first["source_url"] == "https://cfg.example.test/c.dat?***#***"
    assert first["source_archive_sha256"] == archive_sha
    assert first["source_member"] == "attachments/c.dat"
    assert first["recipe_id"] == "explicit-r1"
    assert first["decode_chain"] == ["aes", "gzip", "json"]
    assert first["runtime_observed"] is False
    assert first["crypto_recipe"]["recipe_id"] == "explicit-r1"
    assert first["crypto_recipe"]["gcm_tag_bits"] == 128

    assert second["source_url"] is None
    assert second["source_archive_sha256"] == archive_sha
    assert second["source_member"] == "attachments/no-url.bin"
    assert second["runtime_observed"] is False

    serialized = json.dumps(chains, ensure_ascii=False)
    for secret in (
        _KEY,
        _IV,
        _GCM_AAD,
        _PLAINTEXT_SECRET,
        _URL_USER,
        _URL_PASS,
        _URL_QUERY_SECRET,
        _URL_FRAG_SECRET,
        "MATERIAL_SECRET_NEVER_LEAK",
    ):
        assert secret not in serialized


def test_binding_disagreement_distinct_provenances_and_capped_context_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    blob_sha = hashlib.sha256(blob).hexdigest()
    archive = tmp_path / "bindings.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/cfg.dat", blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    sample_a = "a" * 64
    sample_b = "b" * 64
    base_recipe = {
        "recipe_id": "shared-rid-01",
        "algo": "AES",
        "mode": "CBC",
        "padding": "Pkcs7",
        "key": _KEY,
        "key_encoding": "utf8",
        "iv_derive": "fixed",
        "iv_value": _IV,
        "payload_encoding": "base64",
        "origin": "cryptojs",
        "source": "assets/a.js",
    }
    reports = {
        sample_a: {
            "meta": {"sample_sha256": sample_a, "online": False, "crypto_recipe": dict(base_recipe)},
            "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/a.dat"}],
        },
        sample_b: {
            "meta": {"sample_sha256": sample_b, "online": False},
            "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/b.dat"}],
        },
    }
    attachment = {
        "kind": "config",
        "path": "attachments/cfg.dat",
        "sha256": blob_sha,
        "size": len(blob),
        "complete": True,
        "authorized": True,
        "validation": {"status": "passed"},
        "recipe_id": "shared-rid-01",
        "source_url": "https://cfg.example.test/b.dat",
    }

    # 1a: Explicit recipe_id bound to sample_a disagrees with URL bound to sample_b.
    res_mismatch = fetch_intake.decode_same_archive_configs(
        archive, archive_sha, {"attachments": [attachment]}, reports
    )
    assert res_mismatch["state"] == "failed"
    assert res_mismatch["artifacts"] == []
    assert res_mismatch["control_chains"] == []
    assert res_mismatch["runtime_observed"] is False
    assert res_mismatch["items"][0]["reason_codes"] == ["explicit_recipe_binding_mismatch"]

    # 1b: Same recipe_id + crypto params across distinct provenances must not pick first.
    matching_attachment = dict(attachment, source_url="https://cfg.example.test/a.dat")
    res_distinct_prov = fetch_intake.decode_same_archive_configs(
        archive,
        archive_sha,
        {"attachments": [matching_attachment]},
        reports,
        config_recipes=[dict(base_recipe, source="manual-override.js")],
    )
    assert res_distinct_prov["state"] == "failed"
    assert res_distinct_prov["artifacts"] == []
    assert res_distinct_prov["items"][0]["reason_codes"] == ["ambiguous_recipe_id"]

    # 1c: Capped verified sample context cannot produce decode or attribution claims.
    monkeypatch.setattr(fetch_intake, "MAX_LEADS_PER_REPORT", 1)
    capped_reports = {
        sample_a: {
            "meta": {"sample_sha256": sample_a, "online": False, "crypto_recipe": dict(base_recipe)},
            "leads": [
                {"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/a.dat"},
                {"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/extra.dat"},
            ],
        }
    }
    res_capped = fetch_intake.decode_same_archive_configs(
        archive, archive_sha, {"attachments": [matching_attachment]}, capped_reports
    )
    assert res_capped["state"] == "failed"
    assert res_capped["artifacts"] == []
    assert res_capped["control_chains"] == []
    assert "config_enumeration_budget" in res_capped["items"][0]["reason_codes"]

    # 1d: Control-chain assembly rejects conflicting recipe IDs and conflicting HAR pointers.
    chains = build_control_chains(
        [
            {
                "source_archive_sha256": archive_sha,
                "source_member": "attachments/cfg.dat",
                "sha256": blob_sha,
                "decoded": True,
                "decode_chain": ["aes", "json"],
                "recipe_id": "rid-from-artifact",
                "transforms": [{"step": "aes", "recipe_id": "rid-from-transform"}],
                "domains": ["api.example.test"],
                "ips": [],
            },
            {
                "source_archive_sha256": archive_sha,
                "source_member": "web/capture.har#/log/entries/0",
                "source_entry_pointer": "/log/entries/1",
                "sha256": blob_sha,
                "decoded": True,
                "decode_chain": ["json"],
                "domains": ["api.example.test"],
                "ips": [],
            },
        ],
        None,
        [],
    )
    assert len(chains) == 1
    assert chains[0]["recipe_id"] is None
    assert chains[0]["crypto_recipe"] is None
    assert chains[0]["runtime_observed"] is False


@pytest.mark.parametrize("reverse_order", [False, True])
def test_conflicting_duplicate_member_and_har_pointer_descriptors_fail_closed_in_either_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reverse_order: bool
) -> None:
    _forbid_network(monkeypatch)
    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    blob_sha = hashlib.sha256(blob).hexdigest()
    har_doc = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://cfg.example.test/v1/init.dat"},
                    "_body_truncated": False,
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Length", "value": str(len(blob))}],
                        "content": {
                            "text": base64.b64encode(blob).decode("ascii"),
                            "encoding": "base64",
                        },
                    },
                }
            ]
        }
    }
    har_bytes = json.dumps(har_doc).encode("utf-8")
    har_sha = hashlib.sha256(har_bytes).hexdigest()

    archive = tmp_path / "dup.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/cfg.dat", blob)
        bundle.writestr("web/capture.har", har_bytes)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    sample_sha = "a" * 64
    reports = {
        sample_sha: {
            "meta": {
                "sample_sha256": sample_sha,
                "online": False,
                "crypto_recipe": {
                    "recipe_id": "dup-recipe-01",
                    "algo": "AES",
                    "mode": "CBC",
                    "padding": "Pkcs7",
                    "key": _KEY,
                    "key_encoding": "utf8",
                    "iv_derive": "fixed",
                    "iv_value": _IV,
                    "payload_encoding": "base64",
                },
            },
            "leads": [
                {"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/cfg.dat"},
                {"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/v1/init.dat"},
            ],
        }
    }

    permitted_member = {
        "kind": "config",
        "path": "attachments/cfg.dat",
        "sha256": blob_sha,
        "size": len(blob),
        "complete": True,
        "authorized": True,
        "source_url": "https://cfg.example.test/cfg.dat",
        "validation": {"status": "passed"},
    }
    denied_member = dict(permitted_member, authorized=False)
    member_pair = [denied_member, permitted_member] if reverse_order else [permitted_member, denied_member]

    har_ptr_denied = {"pointer": "/log/entries/0", "capture": {"complete": False}}
    har_ptr_permitted = {"pointer": "/log/entries/0", "capture": {"complete": True}}
    har_ptr_pair = [har_ptr_permitted, har_ptr_denied] if reverse_order else [har_ptr_denied, har_ptr_permitted]
    har_descriptor = {
        "kind": "har",
        "path": "web/capture.har",
        "sha256": har_sha,
        "size": len(har_bytes),
        "complete": True,
        "validation": {"status": "passed"},
        "entries": har_ptr_pair,
    }

    res = fetch_intake.decode_same_archive_configs(
        archive,
        archive_sha,
        {"attachments": [*member_pair, har_descriptor]},
        reports,
    )
    assert res["state"] == "failed"
    assert res["artifacts"] == []
    assert res["control_chains"] == []
    by_target = {
        (row["source_member"], row.get("source_entry_pointer")): row
        for row in res["items"]
    }
    assert by_target[("attachments/cfg.dat", None)]["state"] == "failed"
    assert by_target[("attachments/cfg.dat", None)]["reason_codes"] == [
        "conflicting_duplicate_descriptor"
    ]
    assert by_target[("attachments/cfg.dat", None)]["decoded"] is False
    assert by_target[("web/capture.har", "/log/entries/0")]["state"] == "failed"
    assert by_target[("web/capture.har", "/log/entries/0")]["reason_codes"] == [
        "conflicting_duplicate_descriptor"
    ]
    assert by_target[("web/capture.har", "/log/entries/0")]["decoded"] is False

    for declared, alias in ((archive_sha, "f" * 64), ("f" * 64, archive_sha)):
        entry = dict(permitted_member, source_archive_sha256=declared, archive_sha256=alias)
        rejected = fetch_intake.decode_same_archive_configs(
            archive, archive_sha, {"attachments": [entry]}, reports
        )
        assert not rejected["artifacts"]
        assert not rejected["control_chains"]

    for top_length, capture_length in ((len(har_bytes), len(har_bytes) + 1), (len(har_bytes) + 1, len(har_bytes))):
        descriptor = dict(
            har_descriptor, declared_length=top_length, capture={"declared_length": capture_length},
            entries=[har_ptr_permitted],
        )
        result = fetch_intake.decode_same_archive_configs(
            archive, archive_sha, {"attachments": [descriptor]}, reports
        )
        assert not result["artifacts"]
        assert result["items"][0]["reason_codes"] == ["config_blob_completeness_conflict"]

    for headers in (
        [{"name": "Content-Length", "value": 7}, {"name": "Content-Length", "value": "7"}],
        [{"name": "Content-Length", "value": "7"}, {"name": "Content-Length", "value": 7}],
    ):
        assert fetch_intake._parse_har_headers(headers)[:2] == (None, True)

    for descriptor in (
        dict(har_descriptor, sample_sha256="f" * 64, entries=[har_ptr_permitted]),
        dict(har_descriptor, entries=[dict(har_ptr_permitted, recipe_id="unbound")]),
        dict(har_descriptor, source_url="https://different.example.test/init.dat", entries=[har_ptr_permitted]),
    ):
        result = fetch_intake.decode_same_archive_configs(
            archive, archive_sha, {"attachments": [descriptor]}, reports
        )
        assert not result["artifacts"]
        assert not result["control_chains"]

    clean_url = dict(har_ptr_permitted, source_url="https://cfg.example.test/v1/init.dat")
    conflict_url = dict(clean_url, url="https://different.example.test/init.dat")
    for entries in ([clean_url, conflict_url], [conflict_url, clean_url]):
        result = fetch_intake.decode_same_archive_configs(
            archive, archive_sha, {"attachments": [dict(har_descriptor, entries=entries)]}, reports
        )
        assert not result["artifacts"]
        assert result["items"][0]["reason_codes"] == ["conflicting_duplicate_descriptor"]

    har_len_a = dict(har_ptr_permitted, declared_length=len(blob))
    har_len_b = dict(har_ptr_permitted, declared_length=len(blob) + 1)
    for entries in ([har_len_b], [har_len_a, har_len_b], [har_len_b, har_len_a]):
        rejected = fetch_intake.decode_same_archive_configs(
            archive, archive_sha, {"attachments": [dict(har_descriptor, entries=entries)]}, reports
        )
        assert not rejected["artifacts"]
        assert not rejected["control_chains"]



def test_verified_archive_snapshot_blocks_toctou_bypass_oversize_and_bad_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    assert "_archive_verified" not in inspect.signature(
        fetch_intake.decode_same_archive_configs
    ).parameters

    blob = _aes_cbc_base64(_CONFIG_PAYLOAD)
    blob_sha = hashlib.sha256(blob).hexdigest()
    sample_sha = "a" * 64
    reports = {
        sample_sha: {
            "meta": {
                "sample_sha256": sample_sha,
                "online": False,
                "crypto_recipe": {
                    "recipe_id": "snap-recipe-01",
                    "algo": "AES",
                    "mode": "CBC",
                    "padding": "Pkcs7",
                    "key": _KEY,
                    "key_encoding": "utf8",
                    "iv_derive": "fixed",
                    "iv_value": _IV,
                    "payload_encoding": "base64",
                },
            },
            "leads": [{"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/snap.dat"}],
        }
    }
    manifest = {
        "attachments": [
            {
                "kind": "config",
                "path": "attachments/snap.dat",
                "sha256": blob_sha,
                "size": len(blob),
                "complete": True,
                "authorized": True,
                "source_url": "https://cfg.example.test/snap.dat",
                "validation": {"status": "passed"},
            }
        ]
    }

    # 3a: ZipFile parses only the verified in-memory bytes snapshot (unlinking on-disk path has no effect).
    archive = tmp_path / "snap.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/snap.dat", blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    real_zipfile = zipfile.ZipFile
    seen_types: list[type[Any]] = []

    def _in_memory_only_zipfile(file: Any, *args: Any, **kwargs: Any) -> zipfile.ZipFile:
        seen_types.append(type(file))
        assert isinstance(file, io.BytesIO)
        if archive.exists():
            archive.unlink()
        return real_zipfile(file, *args, **kwargs)

    monkeypatch.setattr(fetch_intake.zipfile, "ZipFile", _in_memory_only_zipfile)
    res_ok = fetch_intake.decode_same_archive_configs(archive, archive_sha, manifest, reports)
    assert res_ok["state"] == "ok"
    assert seen_types == [io.BytesIO]
    assert not archive.exists()

    # 3b: Unsupported directory shape (trailing garbage after EOCD) rejected BEFORE ZipFile construction.
    bad_dir_archive = tmp_path / "trailing.zip"
    with real_zipfile(bad_dir_archive, "w") as bundle:
        bundle.writestr("attachments/snap.dat", blob)
    bad_dir_archive.write_bytes(bad_dir_archive.read_bytes() + b"TRAILING_UNSUPPORTED")
    bad_dir_sha = fetch_intake.file_hash(bad_dir_archive, fetch_intake.MAX_ARCHIVE)

    def _forbid_zipfile(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ZipFile must not be constructed before central directory preflight succeeds")

    monkeypatch.setattr(fetch_intake.zipfile, "ZipFile", _forbid_zipfile)
    res_bad_dir = fetch_intake.decode_same_archive_configs(
        bad_dir_archive, bad_dir_sha, manifest, reports
    )
    assert res_bad_dir["state"] == "failed"
    assert res_bad_dir["reason_codes"] == ["archive_directory_invalid"]
    assert res_bad_dir["artifacts"] == []

    # 3c: Archive exceeding conservative snapshot cap is skipped cleanly without constructing ZipFile.
    oversize_archive = tmp_path / "oversize.zip"
    with real_zipfile(oversize_archive, "w") as bundle:
        bundle.writestr("attachments/snap.dat", blob)
    oversize_sha = fetch_intake.file_hash(oversize_archive, fetch_intake.MAX_ARCHIVE)
    monkeypatch.setattr(fetch_intake, "MAX_CONFIG_SNAPSHOT_BYTES", 16)
    res_oversize = fetch_intake.decode_same_archive_configs(
        oversize_archive, oversize_sha, manifest, reports
    )
    assert res_oversize["state"] == "not_run"
    assert res_oversize["reason_codes"] == ["config_archive_snapshot_budget"]
    assert res_oversize["artifacts"] == []

    # 3d: Mutating source.zip between analyze-data and config_decode inside run() is caught (no bypass).
    monkeypatch.undo()
    _forbid_network(monkeypatch)
    apk_report = {
        "meta": {"crypto_recipe": reports[sample_sha]["meta"]["crypto_recipe"]},
        "leads": reports[sample_sha]["leads"],
    }
    run_dir = tmp_path / "run_toctou"
    run_dir.mkdir()
    run_archive, _, _ = _build_intake_fixture(
        run_dir,
        monkeypatch,
        extra_members={"attachments/snap.dat": blob},
        extra_attachments=manifest["attachments"],
        apk_reports={"default": apk_report},
    )
    orig_process = fetch_intake._process

    def _tamper_between_stages(
        command: list[str], prefix: Path, deadline: float, **kwargs: Any
    ) -> dict[str, Any]:
        result = orig_process(command, prefix, deadline, **kwargs)
        if command[1] != "analyze-data":
            source_copy = prefix.parent.parent / "web" / "source.zip"
            with zipfile.ZipFile(source_copy, "w") as tampered:
                tampered.writestr("attachments/snap.dat", b"swapped-bytes")
        return result

    monkeypatch.setattr(fetch_intake, "_process", _tamper_between_stages)
    receipt = fetch_intake.run(run_archive, tmp_path / "run_toctou_out")
    cfg_stage = next(row for row in receipt["stages"] if row["id"] == "config_decode")
    assert cfg_stage["state"] == "failed"
    assert cfg_stage["reason_codes"] == ["source_archive_mismatch"]


def test_cumulative_decode_work_reserved_upfront_across_failing_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_network(monkeypatch)
    valid_blob = _aes_gcm_raw(_CONFIG_PAYLOAD)
    bad_blob_1 = valid_blob[:-1] + bytes([valid_blob[-1] ^ 0x01])
    bad_blob_2 = valid_blob[:-1] + bytes([valid_blob[-1] ^ 0x02])

    apk_bytes = b"synthetic-budget-apk"
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    archive = tmp_path / "work_budget.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/original.apk", apk_bytes)
        bundle.writestr("attachments/b1.bin", bad_blob_1)
        bundle.writestr("attachments/b2.bin", bad_blob_2)
        bundle.writestr("attachments/b3.bin", valid_blob)
    archive_sha = fetch_intake.file_hash(archive, fetch_intake.MAX_ARCHIVE)

    manifest = {
        "attachments": [
            {
                "kind": "config_blob",
                "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
                "complete": True,
                "validation": {"status": "passed"},
                "recipe_id": "gcm-budget-01",
            }
            for path, data in (
                ("attachments/b1.bin", bad_blob_1),
                ("attachments/b2.bin", bad_blob_2),
                ("attachments/b3.bin", valid_blob),
            )
        ]
    }
    explicit_recipes = [
        {
            "recipe_id": "gcm-budget-01",
            "sample_sha256": apk_sha,
            "algo": "AES",
            "mode": "GCM",
            "padding": "NoPadding",
            "key": _GCM_KEY,
            "key_encoding": "utf8",
            "iv_derive": "fixed",
            "iv_value": _GCM_NONCE,
            "gcm_tag_bits": 128,
            "aad": _GCM_AAD,
            "payload_encoding": "raw",
        }
    ]

    recorded_work_caps: list[int] = []
    real_decode = fetch_intake.decode_config_blob

    def _spy_decode(*args: Any, **kwargs: Any) -> Any:
        call_budget = kwargs.get("budget")
        assert isinstance(call_budget, DecodeBudget)
        recorded_work_caps.append(call_budget.max_work_bytes)
        return real_decode(*args, **kwargs)

    monkeypatch.setattr(fetch_intake, "decode_config_blob", _spy_decode)

    total_budget = DecodeBudget(max_work_bytes=30_000)
    res = fetch_intake.decode_same_archive_configs(
        archive,
        archive_sha,
        manifest,
        {apk_sha: {"meta": {"sample_sha256": apk_sha}}},
        config_recipes=explicit_recipes,
        budget=total_budget,
    )
    assert len(recorded_work_caps) == 2
    assert sum(recorded_work_caps) <= total_budget.max_work_bytes
    by_member = {row["source_member"]: row for row in res["items"]}
    assert by_member["attachments/b1.bin"]["state"] == "failed"
    assert by_member["attachments/b1.bin"]["decoded"] is False
    assert by_member["attachments/b2.bin"]["state"] == "failed"
    assert by_member["attachments/b2.bin"]["decoded"] is False
    assert by_member["attachments/b3.bin"]["state"] == "failed"
    assert by_member["attachments/b3.bin"]["reason_codes"] == ["budget_exhausted"]
    assert "config_decode_budget" in res["reason_codes"]
    assert res["control_chains"] == []
