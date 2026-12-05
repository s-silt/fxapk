"""fxapk-mcp stdio entrypoint: local-only, read-only, corpus root fixed at startup.

Exposes eight read-only projected views over a user-owned local fxapk corpus
via stdio transport: ``corpus_match``, ``evidence_slice``, ``blocked_claims``,
``five_layer_attribution``, ``provider_roles``, ``evidenced_actionability``,
``subpoena_receipts``, and ``decode_provenance``. No resources, prompts,
subscriptions, alternate transports, or write surfaces are registered.
``provider_roles`` and ``evidenced_actionability`` read only the packaged
offline provider catalog.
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
from fxapk_mcp.report_views import (
    blocked_claims,
    decode_provenance,
    evidence_slice,
    evidenced_actionability,
    five_layer_attribution,
    provider_roles,
    subpoena_receipts,
)

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fxapk-mcp",
        description=(
            "Read-only MCP stdio projection of a user-owned fxapk corpus. "
            "Saved-report views do not open separate PCAP ledgers, run cross-view retrieval, "
            "or recompute advisory lead order."
        ),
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
        repack verdict, bounded case counts. Never returns raw paths, config or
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
        compact: Any = None,
    ) -> dict[str, Any]:
        """Return known claim/source visibility codes from one active report.

        ``blocked_claims_state`` is ``unavailable`` (no saved list),
        ``explicit_empty``, ``recognized`` or ``unrecognized_only``;
        ``gap_provenance`` gives per-claim origin and known source gaps.
        ``compact=true`` drops per-source/per-claim detail.
        Read-only projection over a digest-verified archived report under the
        startup corpus root. Never returns raw paths, config or secret values,
        or raw errors.
        """
        try:
            return blocked_claims(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
                compact=compact,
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

    @server.tool(
        name="provider_roles",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def provider_roles_tool(
        sample_sha256: Any = None,
        report_bytes_sha256: Any = None,
        role: Any = None,
        provider_id: Any = None,
        compact: Any = None,
    ) -> dict[str, Any]:
        """Return offline-catalog providers positively observed per role in one active report.

        ``role`` filters to ``edge_provider`` or ``hosting_provider``; ``provider_id``
        must be a catalog id. Observed roles come only from the matching attribution
        layer: edge never implies origin, hosting is not verified origin, and no
        result establishes the operator. Catalog ``intake_status`` and reference
        ``kind``/``reviewed_on`` describe public references, not intake channels.
        No contacts, URLs, keywords or endpoint values are returned.
        """
        try:
            return provider_roles(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
                role=role,
                provider_id=provider_id,
                compact=compact,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    @server.tool(
        name="evidenced_actionability",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def evidenced_actionability_tool(
        sample_sha256: Any = None,
        report_bytes_sha256: Any = None,
        actionability: Any = None,
        compact: Any = None,
    ) -> dict[str, Any]:
        """Return bounded, redacted evidenced investigative actionability for one active report.

        ``actionability`` optionally filters to ``blocked``, ``insufficient_evidence``,
        ``review_required``, or ``actionable_draft_ready``; ``compact=true`` returns
        tier counts and invariant flags only. Never scores ownership likelihood,
        never asserts operator identity, and never returns raw target values,
        recipients, credentials, or paths.
        """
        try:
            return evidenced_actionability(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
                actionability=actionability,
                compact=compact,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    @server.tool(
        name="subpoena_receipts",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def subpoena_receipts_tool(
        sample_sha256: Any = None,
        report_bytes_sha256: Any = None,
        hop_status: Any = None,
        compact: Any = None,
    ) -> dict[str, Any]:
        """Return bounded, fail-closed subpoena-return receipt status for one active report.

        ``hop_status`` optionally filters hops to ``pending``, ``resolved``, or
        ``closed_no_lead``; ``compact=true`` omits per-return details. At this
        report-only boundary, stored verification booleans, hashes, and
        ``case_evidence`` claims are never trusted: outputs stay ``review_only=true``,
        ``independently_authenticated=false``, ``chain_complete=false``, and
        ``closure_promoted=false``. Never returns raw IDs, custody refs, paths,
        target values, or recipient/evidence text.
        """
        try:
            return subpoena_receipts(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
                hop_status=hop_status,
                compact=compact,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    @server.tool(
        name="decode_provenance",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def decode_provenance_tool(
        sample_sha256: Any = None,
        report_bytes_sha256: Any = None,
        decoded_only: Any = None,
        compact: Any = None,
    ) -> dict[str, Any]:
        """Return bounded, secret-free decode provenance and recipe shape metadata for one active report.

        ``decoded_only=true`` filters chains to ``decoded=true``; ``compact=true``
        omits per-chain and per-recipe lists. Always sets ``runtime_observed=false``
        and ``establishes_operator=false``. Never returns keys, IVs, AAD, plaintext,
        URLs, member paths, recipe IDs, or backend domain/IP values.
        """
        try:
            return decode_provenance(
                corpus_root,
                sample_sha256=sample_sha256,
                report_bytes_sha256=report_bytes_sha256,
                decoded_only=decoded_only,
                compact=compact,
            )
        except Exception:
            return {"status": "unavailable", "reason": "report unavailable"}

    return server

_STDERR_RECOVERY = (
    "fxapk-mcp: recovery: verify an owner-authorized local corpus directory and retry with "
    "`fxapk-mcp --corpus-root <local-corpus-dir>`; run `fxapk-mcp --help` for usage or "
    "`fxapk digest <report.json>` to inspect a single local report offline."
)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        root = resolve_corpus_root(args.corpus_root)
    except CorpusRootError as exc:
        # Refusal is a startup policy decision; the message names the rule, not secret data.
        print(f"fxapk-mcp: refusing to start: {exc}", file=sys.stderr)
        print(_STDERR_RECOVERY, file=sys.stderr)
        return 2
    try:
        server = build_server(root)
        server.run(transport="stdio")  # stdio only: no alternate transport is accepted.
    except Exception:
        print("fxapk-mcp: server stopped due to an unexpected error.", file=sys.stderr)
        print(_STDERR_RECOVERY, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
