"""C2：``native_config_channel`` → ``algo_channel`` 日期轮换桶桥接。"""

from __future__ import annotations

from datetime import date

from fxapk.config.algo_channel import bridge_native_templates, md5_date_subdomains
from tests.test_native_config_channel import _analyze, _go_lib


def test_native_channel_exposes_date_bucket_inputs_without_guessing_prefix() -> None:
    ch = _analyze({"lib/arm64-v8a/libgojni.so": _go_lib()}).meta["native_config_channel"]
    bridge = ch["algo_channel_bridge"]
    assert [row["base_domain"] for row in bridge] == [
        "gz.bcebos.com", "oss-accelerate.aliyuncs.com", "jiangsu-10.zos.ctyun.cn",  # leak-scan: allow 断言 _go_lib 夹具里已有的对象存储模板基域
    ]
    row = bridge[0]
    assert row["path"] == "/%s.dat" and row["path_placeholders"] == 1
    assert row["date_bucket"] == "yyyyMMdd" and row["week_year_adjacent"] is True
    # 夹具含截断摘要符号：全长 MD5 候选不能当当日地址。
    assert row["digest"] == "short_md5" and row["digest_compatible"] is False
    assert row["prefix_inputs"] == ["AppName", "SDKVersion"]
    assert "prefix" not in row


def test_full_md5_template_feeds_config_channel_generator() -> None:
    bridge = bridge_native_templates(
        [{"url_template": "https://%s.cdn.example.test/cfg.json"}, {"url_template": "https://static.example.test/x"}],
        ["tryDecryptGCM"], [],
    )
    assert bridge == [{
        "scheme": "https", "base_domain": "cdn.example.test", "path": "/cfg.json", "path_placeholders": 0,
        "date_bucket": "yyyyMMdd", "week_year_adjacent": True, "digest": "md5", "digest_compatible": True,
        "prefix_inputs": [],
    }]
    rows = md5_date_subdomains("p", bridge[0]["base_domain"], [date(2026, 12, 30)], path=bridge[0]["path"])
    assert [r["year_kind"] for r in rows] == ["calendar", "week-year"]
    assert all(r["url"].endswith(".cdn.example.test/cfg.json") for r in rows)
