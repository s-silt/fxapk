"""Shared deterministic synthetic FX2 rows, independent of optional test libraries."""
from dataclasses import replace
from importlib.resources import files

from fxapk.core.handoff_correlator import HandoffCorrelator, Observation


def _classify(contexts, bound=True, independent=True):
    archive = "a" * 64
    url = "https://fixture.invalid/route"
    page = Observation("gateway_response", url, "b" * 64, archive, "/page", True, True, "dedicated")
    app = replace(page, kind="decoded_config", pointer="/app",
                  evidence_sha256="c" * 64 if independent else page.evidence_sha256, bound=bound)
    web_rows, app_rows = [page], [app]
    for on_web, on_target, inherited in contexts:
        side = web_rows if on_web else app_rows
        marker = replace(page, kind="context", scope="inherited" if inherited else "shared",
                         url=url if on_target else "https://other.invalid/route")
        side.insert(0, marker)
    policy = files("fxapk").joinpath("rules", "handoff_correlator.v1.json")
    return HandoffCorrelator(str(policy)).correlate(web_rows, app_rows, archive)
