"""Public-rule safeguards for shared hosting and benign Android wrappers."""

from __future__ import annotations

import pytest

from fxapk.analyzers.backend_credential import load_cloud_credential_providers
from fxapk.analyzers.packing import PackingAnalyzer
from fxapk.analyzers.sensitive_api import SensitiveApiAnalyzer
from fxapk.core.provider_review import catalog_providers
from fxapk.core.tld_policy import private_suffix_boundary, provider_suffix_label
from tests.conftest import FakeContext


@pytest.mark.parametrize(
    "labels", [("pages", "dev"), ("workers", "dev"), ("azurefd", "net"), ("azurestaticapps", "net")]
)
def test_licensed_psl_boundary_does_not_infer_provider(labels: tuple[str, str]) -> None:
    suffix = ".".join(labels)
    tenant = f"test-tenant.{suffix}"
    assert private_suffix_boundary(suffix) == (suffix, None)
    assert private_suffix_boundary(f"child.{tenant}") == (suffix, tenant)
    assert private_suffix_boundary(f"{tenant}.example") is None
    assert provider_suffix_label(tenant) is None


def test_google_enterprise_policy_remains_unverified_intake() -> None:
    google = next(entry for entry in catalog_providers() if entry["provider_id"] == "google_cloud")
    assert google["intake_status"] == "unverified_lead"
    assert google["references"] == []


@pytest.mark.parametrize("name", ["application_secret", "access_key_secret", "tencent_secret_key_backup"])
def test_cloud_config_uses_exact_contextual_names(name: str) -> None:
    assert all(name not in rule.config_keys for rule in load_cloud_credential_providers())


@pytest.mark.parametrize(
    "strings",
    [
        ["Lorg/chromium/webapk/shell_apk/WebApkActivity;"],
        ["Lcom/google/androidbrowserhelper/trusted/LauncherActivity;"],
        ["Landroid/accessibilityservice/AccessibilityService;"],
        ["android.permission.BIND_ACCESSIBILITY_SERVICE"],
    ],
)
def test_framework_or_capability_name_does_not_create_malicious_attribution(strings: list[str]) -> None:
    ctx = FakeContext(files={"classes.dex": b""}, dex_strings=strings)
    packing = PackingAnalyzer().analyze(ctx)
    assert not packing.findings
    assert not packing.leads
    assert SensitiveApiAnalyzer().analyze(ctx).findings == []
