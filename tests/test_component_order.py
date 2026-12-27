"""ApkContext 组件顺序与 androguard 的 getter 返回顺序无关。"""

from __future__ import annotations

import itertools
from typing import Any

from lxml import etree

from fxapk.core.apk import ApkContext

_PACKAGE = "com.example"
_MANIFEST = (
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">'
    "<application>"
    '<activity android:name="com.example.b.Main" android:exported="true"/>'
    '<activity android:name="com.example.a.First"/>'
    '<activity android:name="com.example.c.Third"/>'
    '<service android:name="com.example.s.Two"/>'
    '<receiver android:name="com.example.r.One"/>'
    '<provider android:name="com.example.p.Zed"/>'
    "</application></manifest>"
)
_NAMES = {
    "activity": ["com.example.c.Third", "com.example.a.First", "com.example.b.Main"],
    "service": ["com.example.s.Two", "com.example.s.Zero", "com.example.s.One"],
    "receiver": ["com.example.r.One", "com.example.r.Zero", "com.example.r.Two"],
    "provider": ["com.example.p.Zed", "com.example.p.Alpha", "com.example.p.Mid"],
}


class _Apk:
    def __init__(self, cycles: dict[str, Any] | None = None) -> None:
        self._cycles = cycles or {}

    def get_android_manifest_xml(self) -> Any:
        return etree.fromstring(_MANIFEST.encode("utf-8"))

    def _next(self, kind: str) -> list[str]:
        return list(next(self._cycles[kind]))

    def get_activities(self) -> list[str]:
        return self._next("activity")

    def get_services(self) -> list[str]:
        return self._next("service")

    def get_receivers(self) -> list[str]:
        return self._next("receiver")

    def get_providers(self) -> list[str]:
        return self._next("provider")


def _context(apk: _Apk) -> ApkContext:
    ctx = object.__new__(ApkContext)
    ctx._apk = apk
    ctx.__dict__["_pkg_decision"] = (_PACKAGE, None)
    return ctx


def test_collect_components_sorts_names_whatever_the_getter_order() -> None:
    ctx = _context(_Apk())
    names = _NAMES["activity"]
    first = [(c.name, c.exported, c.kind) for c in ctx._collect_components("activity", lambda: list(names))]
    assert first == [
        ("com.example.a.First", False, "activity"),
        ("com.example.b.Main", True, "activity"),
        ("com.example.c.Third", False, "activity"),
    ]
    second = [(c.name, c.exported, c.kind) for c in ctx._collect_components("activity", lambda: list(reversed(names)))]
    assert second == first


def test_components_are_identical_across_contexts_when_androguard_order_varies() -> None:
    cycles = {
        kind: itertools.cycle([names, list(reversed(names))]) for kind, names in _NAMES.items()
    }
    apk = _Apk(cycles)
    first, second = _context(apk).components(), _context(apk).components()
    for kind, attr in (("activity", "activities"), ("service", "services"),
                       ("receiver", "receivers"), ("provider", "providers")):
        one, two = getattr(first, attr), getattr(second, attr)
        assert [(c.name, c.exported, c.kind) for c in one] == [(c.name, c.exported, c.kind) for c in two]
        assert [c.name for c in one] == sorted(_NAMES[kind])
