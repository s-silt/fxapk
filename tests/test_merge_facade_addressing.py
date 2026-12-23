"""PB-2e：拆出的 ``_merge_*`` 运行期经门面 ``fxapk.dynamic.merge`` 取可打桩函数。"""

from __future__ import annotations

import pytest

from fxapk.dynamic import merge


def test_crypto_events_are_read_through_the_facade_loader(monkeypatch: pytest.MonkeyPatch) -> None:
    events = [{"kind": "cipher", "algorithm": "AES"}]
    monkeypatch.setattr(
        merge, "_load_events_field", lambda path, field: events if field == "crypto_events" else []
    )
    assert merge._load_crypto_events("runtime_report.json") == events


def test_ebpf_sticky_carry_uses_the_facade_rank_table(monkeypatch: pytest.MonkeyPatch) -> None:
    # 门面 _prior_ebpf_sticky 与拆出的 _carry_ebpf_sticky 共用一张排名表：打桩须两边同时生效。
    monkeypatch.setattr(merge, "_EBPF_STICKY_RANK", {"wrapper": 1, "unknown": 2, "custom": 3})
    receipt: dict[str, object] = {"sticky_capture_apk_identity_which": "unknown"}
    merge._carry_ebpf_sticky(receipt, ("custom", ""))
    assert receipt["sticky_capture_apk_identity_which"] == "custom"
    assert receipt["sticky_carried"] is True
