"""Guard the non-publishing rehearsal's direct input coverage."""
from pathlib import Path

import yaml

from tools.release_preflight import PROJECTS


def test_rehearsal_triggers_for_every_release_preflight_input() -> None:
    workflow_path = ".github/workflows/release-evidence-check.yml"
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.load((root / workflow_path).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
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
        *PROJECTS,
    } <= set(triggers["pull_request"]["paths"])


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
    preflight = next(i for i, step in enumerate(steps) if step.get("id") == "release-preflight")
    assert "--build-manifest release-build-manifest.json" in steps[preflight]["run"]
    publish = uses.index("pypa/gh-action-pypi-publish@release/v1")
    release = next(i for i, step in enumerate(steps) if step.get("name") == "Create GitHub Release")
    assert preflight < attest < publish < release
