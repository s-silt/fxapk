# fxapk-mcp

Opt-in, self-contained, read-only MCP stdio server projecting the local fxapk
analysis corpus to MCP hosts.

## Exposed Tools

Exactly 8 read-only, redacted tools are exposed (all annotated with `readOnlyHint=true`,
`destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`):

- `corpus_match`: match active corpus samples by exact `sample_sha256`,
  `package_name`, and/or `passive_ja4`.
- `evidence_slice`: return bounded, typed evidence metadata matching a 16-hex
  `evidence_id` in one digest-verified active report (optional `report_bytes_sha256`).
- `blocked_claims`: return known claim/source visibility codes from one active
  report's `meta.visibility` (optional `report_bytes_sha256`).
- `five_layer_attribution`: return five-layer closure statuses and fixed
  provider request checklists for one active report (optional `report_bytes_sha256`).
- `provider_roles`: list offline-catalog providers positively observed per role
  (`edge_provider` / `hosting_provider`) in one active report's endpoint
  attribution layers. Optional `role`, `provider_id`, `compact`,
  `report_bytes_sha256`. Each provider carries `observed_roles`, intake status,
  reference `kind`/`reviewed_on`, and one fixed curated `request_checklists` entry
  per observed role (also in compact mode). `catalog_candidate_roles` are
  possibilities, never observations, and get no checklist. Output never includes
  contacts, URLs, match keywords, raw endpoint values or IPs, and sets
  `establishes_origin=false` / `establishes_operator=false`.

- `evidenced_actionability` returns report-backed investigative actionability
  tiers, not ownership scores or operator identity.
- `subpoena_receipts` returns review-only receipt statuses. It does not
  independently authenticate receipts, complete the chain, or promote closure.
- `decode_provenance` returns saved decode statuses and recipe shape metadata,
  not keys, IVs, AAD, plaintext, or proof of runtime activity or operator identity.

These three views accept an optional `report_bytes_sha256` binding and
`compact` projection. Missing report evidence is not recomputed.

## Properties

- Local stdio transport only (`transport="stdio"`, `subscriptions=False`). No
  network listener, no transport choice, no resources, no prompts, no write tools.
- The corpus root is required at startup (`--corpus-root`), owned by the person
  launching the server. It is never a tool parameter, so an untrusted client
  cannot redirect reads at arbitrary paths.
- Direct bounded JSONL and archived-report reader: `manifest.jsonl`, catalog,
  and digest-verified reports are read with strict byte and row caps. Zero
  writes and no network access. A checkpointed SQLite index can be reused
  with `mode=ro&immutable=1` only after independent verification against the
  authoritative JSONL and catalog, with no WAL, SHM, or journal sidecars.
  Otherwise reads fall back to the authoritative JSONL.
- Path confinement: the corpus root must be an existing, user-owned directory.
  Symlinks, reparse points, junctions, and UNC paths are refused at startup and
  per-file. No reads outside the resolved root.
- Allowlist-only projections: tools return only narrow typed metadata and fixed
  diagnostic statuses (`invalid_query` / `unavailable`). Never raw paths, never
  raw secret/config values, never raw exception payloads or tracebacks.

## Offline review boundaries

Saved-report views project redacted summaries only. PCAP `flow_window_review` is a separate ledger field; use `fxapk corpus cross-view-candidates` for local candidates and `fxapk digest` for advisory lead ordering. MCP does not recompute those results or treat them as identity or attribution.

## Installation & Usage

`fxapk-mcp` is an optional standalone plugin that requires a compatible `fxapk`
core installation. From a compatible `fxapk` repository
checkout:

```
pip install -e .
pip install -e plugins/fxapk-mcp
fxapk-mcp --corpus-root /path/to/corpus
```

Point an MCP host at the command as a stdio subprocess.

### Older installed cores

The full `provider_roles` tool needs the provider catalog API
(`load_provider_subpoena_catalog`, `catalog_providers`, `observed_catalog_roles`)
from a matching `fxapk` checkout. Released cores that predate it, such as
`fxapk` v2.1.0, can still start the server and list all 8 tools, but `provider_roles`
returns `{"status": "unavailable"}` with a reason pointing to a matching checkout.
Use a matching core and compatible report for the full set of views. Missing
inputs do not trigger fallback observations or change evidence status.
