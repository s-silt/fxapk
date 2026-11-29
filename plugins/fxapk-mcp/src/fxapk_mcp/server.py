"""fxapk-mcp stdio entrypoint: local-only, read-only, corpus root fixed at startup.

Exposes exactly four read-only projected views over a user-owned local fxapk
corpus via stdio transport: ``corpus_match``, ``evidence_slice``,
``blocked_claims``, and ``five_layer_attribution``. No resources, prompts,
subscriptions, alternate transports, or write surfaces are registered.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

from fxapk_mcp.corpus_io import CorpusRootError, read_manifest_entries, resolve_corpus_root
from fxapk_mcp.projection import corpus_match
from fxapk_mcp.report_views import blocked_claims, evidence_slice, five_layer_attribution

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fxapk-mcp",
        description="Read-only MCP stdio projection of a user-owned fxapk corpus.",
    )
    parser.add_argument(
        "--corpus-root",
        required=True,
        help="Owner-authorized local corpus root directory (required at startup; never a tool parameter).",
    )
    return parser


def build_server(corpus_root: Path) -> MCPServer:
    """Construct the server with the corpus root captured in closure, never in tools."""
    server = MCPServer("fxapk-mcp", subscriptions=False)

    @server.tool(
        name="corpus_match",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def corpus_match_tool(
        sample_sha256: Any = None,
        package_name: Any = None,
        passive_ja4: Any = None,
    ) -> dict[str, Any]:
        """Match corpus samples by exact sha256 / package name / passive JA4 fingerprint.

        Read-only, allowlisted metadata only: sample identity, package name,
        repack verdict, bounded case ids. Never returns raw paths, config or
        secret values, or raw errors. At least one well-formed filter is
        required; quarantined rows are never visible.
        """
        try:
            entries = read_manifest_entries(corpus_root)
            return corpus_match(
                entries,
                sample_sha256=sample_sha256,
                package_name=package_name,
                passive_ja4=passive_ja4,
            )
        except Exception:
            return {"status": "unavailable", "reason": "corpus read failed", "matches": []}

    @server.tool(
        name="evidence_slice",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def evidence_slice_tool(
        sample_sha256: Any = None,
        evidence_id: Any = None,
        report_bytes_sha256: Any = None,
    ) -> dict[str, Any]:
        """Return bounded, typed evidence metadata for an evidence_id in one active report.

        Read-only projection over a digest-verified archived report under the
        startup corpus root. Never returns raw paths, config or secret values,
        or raw errors.
        """
        try:
            return evidence_slice(
                corpus_root,
                sample_sha256=sample_sha256,
                evidence_id=evidence_id,
                report_bytes_sha256=report_bytes_sha256,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    @server.tool(
        name="blocked_claims",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def blocked_claims_tool(
        sample_sha256: Any = None,
        report_bytes_sha256: Any = None,
    ) -> dict[str, Any]:
        """Return known claim/source visibility codes from one active report.

        Read-only projection over a digest-verified archived report under the
        startup corpus root. Never returns raw paths, config or secret values,
        or raw errors.
        """
        try:
            return blocked_claims(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    @server.tool(
        name="five_layer_attribution",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def five_layer_attribution_tool(
        sample_sha256: Any = None,
        report_bytes_sha256: Any = None,
    ) -> dict[str, Any]:
        """Return five-layer closure statuses and fixed provider request guidance for one active report.

        Read-only projection over a digest-verified archived report under the
        startup corpus root. Never returns raw paths, config or secret values,
        or raw errors.
        """
        try:
            return five_layer_attribution(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    return server

def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        root = resolve_corpus_root(args.corpus_root)
    except CorpusRootError as exc:
        # Refusal is a startup policy decision; the message names the rule, not secret data.
        print(f"fxapk-mcp: refusing to start: {exc}", file=sys.stderr)
        return 2
    server = build_server(root)
    server.run(transport="stdio")  # stdio only: no alternate transport is accepted.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
