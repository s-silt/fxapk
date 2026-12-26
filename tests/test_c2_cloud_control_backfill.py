"""C2：云控回包信封先按 crypto_recipe 解密再做 dead-drop 二级 C2 分析；WebSocket 帧回灌端点与链上地址。"""

from __future__ import annotations

import json
from pathlib import Path

from fxapk.core.models import LeadCategory
from fxapk.dynamic import cryptohook, merge
from tests.test_merge import _C5B_TS, _c5b_encrypt, _c5b_recipe_meta, _make_report

TRON = "TJCnKsPa7y5okkXvQAidZBzqx3QyQ6sxMW"
# 需经 infra 判「建议调证」才浮出：保留地址后缀会被判不可调证，故用与 test_merge 相同的合成 .vip 基域。
C2A = "synthetic-c2a.vip"  # leak-scan: allow 与 test_merge 同源的合成 C2 基域
C2B = "synthetic-c2b.vip"  # leak-scan: allow 与 test_merge 同源的合成 C2 基域


def _runtime(tmp_path: Path, **fields: object) -> str:
    path = tmp_path / "runtime_report.json"
    path.write_text(json.dumps({"package_name": "com.test.app", "source": "runtime", "endpoints": [], **fields},
                               ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_encrypted_cloud_control_reply_surfaces_secondary_c2(tmp_path: Path) -> None:
    body = json.dumps({"data": _c5b_encrypt(json.dumps({"node": f"https://real-backend.{C2B}/in"})),
                       "timestamp": _C5B_TS})
    rr = _runtime(tmp_path, messages=[{"url": f"https://cmd.{C2A}/cfg", "response_body": body}])
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})
    stats = merge.resolve_dead_drop_c2(report, rr)
    assert stats["decrypted_responses"] == 1 and stats["secondary_c2"] == 1
    assert any(lead.value == f"real-backend.{C2B}" for lead in report.leads)
    # 无配方：信封密文里没有可读域名，不浮出。
    assert merge.resolve_dead_drop_c2(_make_report(), rr)["secondary_c2"] == 0


def test_websocket_frames_backfill_endpoints_and_chain_addresses(tmp_path: Path) -> None:
    frame = {"type": "apkscan-credential", "source": "okhttp-websocket", "url": f"wss://ws.{C2A}/push",
             "direction": "in", "opcode": "text", "ts": 1,
             "body": json.dumps({"pay": TRON, "next": f"https://pay.{C2B}/order"})}
    assert cryptohook.normalize_credential_event({**frame, "direction": "sideways"}) is None
    rr = _runtime(tmp_path, credential_events=[frame])
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, rr)
    assert stats["websocket_chain_addresses"] == 1 and stats["credential_leads"] == 0
    pay = next(lead for lead in report.leads if lead.category == LeadCategory.PAYMENT)
    assert pay.value == TRON and pay.advice == "建议调证"
    values = {ep.value for ep in report.endpoints}
    assert f"https://pay.{C2B}/order" in values
    assert report.meta["runtime_websocket_frames"]["frames"] == 1
    assert not any(lead.category == LeadCategory.RUNTIME_CREDENTIAL for lead in report.leads)


def test_decrypted_reply_alone_does_not_count_as_observed_contact(tmp_path: Path) -> None:
    body = json.dumps({"data": _c5b_encrypt(json.dumps({"node": f"https://real-backend.{C2B}/in"})),
                       "timestamp": _C5B_TS})
    rr = _runtime(tmp_path, messages=[{"url": f"https://cmd.{C2A}/cfg", "response_body": body}])
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})
    merge.decrypt_runtime_messages(report, rr)  # 管线顺序：先信封解密（产 runtime-decrypted 端点）
    merge.resolve_dead_drop_c2(report, rr)
    lead = next(lead for lead in report.leads if lead.value == f"real-backend.{C2B}")
    assert lead.confidence.name != "HIGH"


def test_inbound_frame_accounts_and_outbound_wording(tmp_path: Path) -> None:
    inbound = {"type": "apkscan-credential", "source": "okhttp-websocket", "url": f"wss://ws.{C2A}/push",
               "direction": "in", "opcode": "text", "ts": 1,
               "body": json.dumps({"payee": {"bank_card_no": "6222020200112233445", "name": "x"}})}
    outbound = {**inbound, "direction": "out", "body": json.dumps({"bank_card_no": "6222020200999988887", "to": TRON})}
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, _runtime(tmp_path, credential_events=[inbound, outbound]))
    assert stats["websocket_accounts"] == 1
    values = {lead.value: lead for lead in report.leads if lead.category == LeadCategory.PAYMENT}
    assert "6222020200112233445" in values and "6222020200999988887" not in values
    assert "出站" in values[TRON].subject


def test_invalid_live_recipe_keeps_static_fallback() -> None:
    from fxapk.core import appcrypto

    cands = merge._recipe_candidates(appcrypto, _c5b_recipe_meta(), {"algo": "NOPE", "key": "zz"})
    assert any(c == appcrypto.CryptoRecipe.from_meta(_c5b_recipe_meta()) for c in cands)


def test_login_account_is_not_a_payee_account() -> None:
    assert merge._websocket_accounts(json.dumps({"loginAccount": "user1234", "bankCardNo": "6222020200112233445"})) == [
        ("bankCardNo", "6222020200112233445")]
