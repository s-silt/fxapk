"""core.textutil 单测：C4 is_noise_bare_ip 扩展（bogon/保留段）。

注意：noise_ips denylist（1.2.3.4 / 13.3.3.7 等版本号/占位）由调用方（endpoints/
js_bundle/jadx）处理，textutil 保持零规则依赖，故此处只验证 bogon/保留段判定。
"""

from __future__ import annotations

from fxapk.core.textutil import is_noise_bare_ip


def test_zero_first_or_last_octet_is_noise():
    assert is_noise_bare_ip("0.0.0.0") is True
    assert is_noise_bare_ip("10.0.0.0") is True
    assert is_noise_bare_ip("8.8.8.0") is True  # leak-scan: allow 末段零分支自测，必须使用非保留公网形态的 .0 才能命中专用判据
    assert is_noise_bare_ip("0.1.2.3") is True


def test_private_loopback_linklocal_reserved_are_noise():
    for ip in (
        "10.0.0.5",
        "192.168.1.100",
        "172.16.5.9",
        "127.0.0.1",
        "169.254.1.1",
        "240.0.0.1",      # 保留段 (class E)
        "224.0.0.1",      # leak-scan: allow 多播分支自测，必须使用真实多播段字面才能验证 multicast 判据
    ):
        assert is_noise_bare_ip(ip) is True, f"{ip} 应判噪音（bogon/保留段）"


def test_real_public_ips_not_noise():
    # 真实公网 IP（全球可达）不是 bogon/保留段 → 非噪音（不得误杀）。
    for ip in ("8.8.8.8", "139.59.12.34", "1.1.1.1", "104.16.5.7"):  # leak-scan: allow is_noise_bare_ip 阴性夹具，验公网 IP 不被判噪音，值必须是公网字面
        assert is_noise_bare_ip(ip) is False, f"{ip} 不应判噪音"


def test_doc_testnet_ranges_are_noise():
    # RFC5737 文档示例段（192.0.2/24 / 198.51.100/24 / 203.0.113/24）在 Python 3.12+
    # is_private=True，裸出现作示例数据噪音被过滤（URL host 内仍走 host 通道）。
    for ip in ("192.0.2.5", "198.51.100.7", "203.0.113.45"):
        assert is_noise_bare_ip(ip) is True, f"{ip} 应判文档示例段噪音"


def test_version_like_ips_not_caught_by_bogon():
    # 13.3.3.7 / 2.1.5.1 / 3.2.16.7 / 1.2.3.4 不属任何保留段
    # （靠 noise_ips denylist 在调用方过滤，textutil 本身不挡）。
    for ip in ("13.3.3.7", "2.1.5.1", "3.2.16.7", "1.2.3.4"):
        assert is_noise_bare_ip(ip) is False


def test_non_ipv4_returns_false():
    assert is_noise_bare_ip("not.an.ip") is False
    assert is_noise_bare_ip("1.2.3") is False
    assert is_noise_bare_ip("999.1.1.1") is False


def test_ipv6_url_host_validation_and_tail_stripping() -> None:
    """valid_url_host / host_from_url / strip_url_tail / host_is_private 须完整支持方括号 IPv6。"""
    from fxapk.core.textutil import (
        host_from_url,
        host_is_private,
        parse_ip,
        parse_ipv6,
        strip_url_tail,
        valid_url_host,
    )

    h = "https" + "://"
    assert strip_url_tail(h + "[2001:db8::1]") == h + "[2001:db8::1]"
    assert strip_url_tail(h + "[2001:db8::1].") == h + "[2001:db8::1]"
    assert strip_url_tail(h + "[2001:db8::1]].") == h + "[2001:db8::1]"
    assert host_from_url(h + "[2001:DB8::1]:8443/api") == "[2001:db8::1]"
    assert host_from_url(h + "[2001:db8::1") == ""
    assert host_from_url(h + "[2001:db8::1]bad/x") == ""
    assert valid_url_host("[2001:db8::1]") is True
    assert valid_url_host("2001:db8::1") is True
    assert valid_url_host("[not-ipv6]") is False
    assert valid_url_host("[2001:db8::1") is False
    assert parse_ipv6("[2001:DB8::1]") is not None
    assert str(parse_ip("[2001:DB8::1]")) == "2001:db8::1"
    assert host_is_private("[::1]") is True
    assert host_is_private("[::1]:8443") is True
    assert host_is_private("[fe80::1]") is True
    assert host_is_private("[2001:db8::1]") is True
    assert host_is_private("[2002:0a00:0001::1]:8443") is True
    assert host_is_private("[64:ff9b::10.0.0.1]") is True  # leak-scan: allow RFC 6052 NAT64 内嵌私网自测
    assert host_from_url(h + "[2001:db8::1] :8443/x") == ""
    assert host_from_url(h + "[2001:db8::1]:80\u00b2/x") == ""
    assert host_from_url(h + "example.com:99999/x") == ""


def test_host_from_url_rejects_overlong_port_digits_without_raising() -> None:
    """端口数字串超过 5 位直接判无效：5000 位数字既不触发整数转换长度上限异常，也不被当成合法端口。"""
    from fxapk.core.textutil import host_from_url

    h = "https" + "://"
    # 带前导零、数值为 443 的 5000 位端口串：不限长就 int() 的实现在解释器设有整数转换位数上限时
    # 抛异常，上限关闭时则按端口 443 误收主机——两种解释器配置下都能检出。
    overlong = "0" * 4997 + "443"
    assert host_from_url(f"{h}[2001:db8::1]:{overlong}/api") == ""
    assert host_from_url(f"{h}host.example.test:{overlong}/api") == ""
    assert host_from_url(f"{h}[2001:db8::1]:{overlong}") == ""
    assert host_from_url(f"{h}host.example.test:{overlong}") == ""
    # 6 位数字即超长（含前导零写法），5 位以内仍按数值范围判定。
    assert host_from_url(f"{h}[2001:db8::1]:165535/api") == ""
    assert host_from_url(f"{h}host.example.test:065535/api") == ""
    assert host_from_url(f"{h}[2001:db8::1]:65535/api") == "[2001:db8::1]"
    assert host_from_url(f"{h}host.example.test:65535/api") == "host.example.test"
    assert host_from_url(f"{h}host.example.test:00443/api") == "host.example.test"
    assert host_from_url(f"{h}host.example.test:65536/api") == ""
    assert host_from_url(f"{h}[2001:db8::1]:0/api") == ""
