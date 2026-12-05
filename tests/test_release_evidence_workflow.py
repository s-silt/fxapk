"""Guard the non-publishing rehearsal's direct input coverage."""
from pathlib import Path

import yaml

from tools.release_preflight import PROJECTS


def test_rehearsal_triggers_for_every_release_preflight_input() -> None:
    workflow_path = ".github/workflows/release-evidence-check.yml"
    root = Path(__file__).resolve().parents[1]
    raw_rehearsal = (root / workflow_path).read_text(encoding="utf-8")
    workflow = yaml.load(raw_rehearsal, Loader=yaml.BaseLoader)
    triggers = workflow["on"]
    assert set(triggers) == {"pull_request", "workflow_dispatch"}
    assert {
        workflow_path,
        ".github/workflows/release.yml",
        ".github/release-notes-template.md",
        "tools/release_preflight.py",
        "tools/verify_release_license.py",
        "LICENSE",
        "plugins/*/LICENSE",
        "CHANGELOG.md",
        "plugins/fxapk-hermes/MANIFES[T].in",
        "plugins/fxapk-mcp/MANIFES[T].in",
        "plugins/fxapk-ebpf/MANIFES[T].in",
        *PROJECTS,
    } <= set(triggers["pull_request"]["paths"])
    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["manifest-roundtrip"]
    assert workflow["jobs"]["manifest-readback"]["permissions"] == {"actions": "read"}
    assert "gh-action-pypi-publish" not in raw_rehearsal
    assert "gh release create" not in raw_rehearsal
    readback = next(step["run"] for step in workflow["jobs"]["manifest-readback"]["steps"])
    assert f"length == {2 * len(PROJECTS) + 1}" in readback
    assert f"== {len(PROJECTS)}" in readback


def test_rehearsal_checks_built_archives_before_preflight() -> None:
    root = Path(__file__).resolve().parents[1]
    path = root / ".github/workflows/release-evidence-check.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    steps = workflow["jobs"]["manifest-roundtrip"]["steps"]
    setup = next(step for step in steps if step.get("uses", "").startswith("actions/setup-python@"))
    assert setup["with"]["python-version"] == "3.11"
    build = next(step["run"] for step in steps if step.get("id") == "preflight")
    # Keep the exact lower bound and test the packages that preflight will inventory.
    assert "'setuptools==77.0.3'" in build
    assert "python -m build --no-isolation" in build.splitlines()
    assert '[sys.executable, "-m", "build", "--no-isolation", str(Path(project).parent)' in build
    assert build.index("cp dist/") < build.index("python -m tools.verify_release_license")
    assert build.index("python -m tools.verify_release_license") < build.index("python tools/release_preflight.py")


ATTEST = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"


def _release_workflow() -> dict:
    root = Path(__file__).resolve().parents[1]
    path = root / ".github/workflows/release.yml"
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def test_release_attests_only_verified_archives_before_publishing() -> None:
    workflow = _release_workflow()
    assert set(workflow["on"]) == {"push"}
    assert workflow["on"]["push"]["tags"] == ["v*"]
    assert workflow["permissions"] == {"contents": "read"}
    assert "permissions" not in workflow["jobs"]["version-contract"]
    job = workflow["jobs"]["publish"]
    assert job["permissions"] == {"id-token": "write", "contents": "write", "attestations": "write"}
    steps = job["steps"]
    uses = [step.get("uses", "") for step in steps]
    attest = uses.index(ATTEST)
    assert uses.count(ATTEST) == 1
    assert not any(u.startswith("actions/attest-build-provenance@") and u != ATTEST for u in uses)
    subjects = steps[attest]["with"]["subject-path"].split()
    assert subjects == ["release-assets/*.whl", "release-assets/*.tar.gz"]
    hashing = next(step["run"] for step in steps if step.get("name") == "Hash release archives")
    assert hashing.index("cp dist/") < hashing.index("python -m tools.verify_release_license")
    build_step = next(step["run"] for step in steps if step.get("name") == "Build sdist + wheel")
    for project in PROJECTS[1:]:
        assert f"python -m build {Path(project).parent.as_posix()}" in build_step
    plugin_smoke = next(
        step["run"]
        for step in steps
        if step.get("name") == "Plugin registration smoke on the exact wheels to be released"
    )
    assert "fxapk_hermes-*.whl" in plugin_smoke
    assert "fxapk_mcp-*.whl" in plugin_smoke
    assert "fxapk_ebpf-*.whl" in plugin_smoke
    assert "--no-deps" in plugin_smoke
    preflight = next(i for i, step in enumerate(steps) if step.get("id") == "release-preflight")
    assert "--build-manifest release-build-manifest.json" in steps[preflight]["run"]
    publish = uses.index("pypa/gh-action-pypi-publish@release/v1")
    release = next(i for i, step in enumerate(steps) if step.get("name") == "Create GitHub Release")
    assert preflight < attest < publish < release


def test_ci_lint_and_package_smoke_cover_hermes_and_mcp() -> None:
    root = Path(__file__).resolve().parents[1]
    ci = yaml.load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    lint_steps = ci["jobs"]["lint"]["steps"]
    ruff_run = next(step["run"] for step in lint_steps if step.get("name") == "Ruff (lint)")
    pyright_run = next(step["run"] for step in lint_steps if step.get("name") == "Pyright (type check)")
    assert "plugins/fxapk-hermes/src" in ruff_run
    assert "plugins/fxapk-mcp/src" in ruff_run
    assert "plugins/fxapk-ebpf/src" in ruff_run
    assert "plugins/fxapk-hermes/src" in pyright_run
    assert "plugins/fxapk-ebpf/src" in pyright_run
    for mod in ("__init__.py", "corpus_io.py", "projection.py", "report_views.py", "provenance_views.py"):
        assert f"plugins/fxapk-mcp/src/fxapk_mcp/{mod}" in pyright_run

    smoke_steps = ci["jobs"]["package-smoke"]["steps"]
    build_wheels = next(step["run"] for step in smoke_steps if step.get("name") == "Build wheels")
    assert "python -m build --wheel plugins/fxapk-hermes --outdir plugin-dist" in build_wheels
    assert "python -m build --wheel plugins/fxapk-mcp --outdir plugin-dist" in build_wheels
    assert "python -m build --wheel plugins/fxapk-ebpf --outdir plugin-dist" in build_wheels
    plugin_smoke = next(
        step["run"]
        for step in smoke_steps
        if step.get("name") == "Plugin registration smoke on the exact built wheels"
    )
    assert "fxapk_hermes-*.whl" in plugin_smoke
    assert "fxapk_mcp-*.whl" in plugin_smoke
    assert "fxapk_ebpf-*.whl" in plugin_smoke
    assert "--no-deps" in plugin_smoke
