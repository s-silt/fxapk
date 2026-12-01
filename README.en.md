<h1 align="center">fxapk</h1>

<p align="center">
  APK forensic analysis CLI<br>
  <sub>Turns samples, traffic and existing web evidence into leads, preserving sources, coverage and open items.<br>Outputs support review; they do not replace original evidence or human attribution.</sub>
</p>

<p align="center"><a href="README.md">中文</a> &nbsp;·&nbsp; <strong>English</strong></p>
<p align="center">
  <a href="https://github.com/s-silt/fxapk/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/s-silt/fxapk/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/s-silt/fxapk/releases/latest">Latest release</a> &nbsp;·&nbsp; Python 3.11+ &nbsp;·&nbsp; <a href="LICENSE">MIT</a>
</p>

`fxapk` extracts leads from APKs, authorized device traffic and saved web evidence, recording sources, attribution and coverage gaps. It is a Python CLI; no exe or GUI is provided.

## Quick start

```bash
python -m pip install fxapk
fxapk selfcheck --offline
fxapk analyze app.apk --offline --out out
fxapk digest out/app.json
```

Static analysis needs no device. `selfcheck --offline` (equivalent to `--no-probe`) skips outward network connectivity and `adb` device probes while still checking local executable paths and static metadata presence for optional Python extras and plugins (without checking version constraints or importing runtimes); offline analysis (`analyze --offline`) skips third-party passive attribution enrichment and `bgp_topology`. Download artifacts and checksums from the [latest release](https://github.com/s-silt/fxapk/releases/latest); see [USAGE.en.md](USAGE.en.md) for source installation, credentials and optional tools.

Optional `fxapk[jadx]` from this source checkout (`python -m pip install ".[jadx]"`) installs `tree-sitter` and `tree-sitter-java` (regex remains default; API-only `structure_backend="tree_sitter"` with bounded regex fallback and no CLI flag). Offline static capabilities and limits: protected Android cloud exact candidates are extracted offline without verification and are always redacted; the bounded offline UniApp/DCloud analyzer reads only expected paths while skipping sensitive subtrees; the offline provider subpoena catalog separates verified official references from unverified leads; passive JA4 from complete recorded ClientHello provides weak corpus sharing only, never the same actor; local CDN/tenant hints, passive `bgp_topology` routing context, and unverified origin candidate-review summaries never establish Origin or operator (core MIT; original PSL data is separately MPL-2.0, see [fxapk/rules/THIRD_PARTY_NOTICES.md](fxapk/rules/THIRD_PARTY_NOTICES.md)). PyPI publishing remains core-only; optional plugins are not published to PyPI (no plain PyPI install commands). [fxapk-hermes](plugins/fxapk-hermes/README.md) (explicit `fxapk hermes inspect local.hbc`, offline v89, bounded `python -I` static host-only extraction, no automatic scan) and [fxapk-mcp](plugins/fxapk-mcp/README.md) (local read-only stdio server started with `--corpus-root`, no network or writes, zero-write verified derived SQLite index reuse with authoritative JSONL fallback, exposing five read-only tools — `corpus_match`, `evidence_slice`, `blocked_claims`, `five_layer_attribution`, `provider_roles`; pair with matching 2.2.0 core for the full toolset, as `provider_roles` returns `unavailable` on 2.1.0) are included in planned 2.2.0 GitHub Release attachment packaging and no-publish rehearsal readiness (7 builds, 14 archives plus `SHA256SUMS.txt` — not yet a shipped release tag; source installs remain documented in each plugin README).

## Common tasks

| Task | Command |
| --- | --- |
| Analyze saved web evidence | `fxapk analyze-web <directory> --out out` |
| Ingest a saved fxfetch task | `fxapk intake-fetch <ZIP> --fxfetch <trusted-local-CLI> --out <new-directory>` |
| Review targeted offline evidence | `fxapk evidence-review <manifest> --out <new-directory>` |
| Archive and verify original bytes | `fxapk evidence pack <directory> --out evidence.zip` · `fxapk evidence verify evidence.zip` |
| Inspect device setup | `fxapk doctor --no-fix` |

`analyze` is online by default; `doctor` repairs devices and `auto` installs and runs samples, requiring corresponding authorization. `digest` provides limited redaction; reports and archives may contain raw values. See [privacy boundaries](USAGE.en.md#privacy-and-output). Both `digest` and `letters` require top-level JSON object report inputs and exit 1 before emitting output on non-objects. Check original evidence before drawing conclusions. Storage integrity, analysis completion, case closure and human acceptance are independent states.

## Documentation

- [Commands and flags](USAGE.en.md) · [Agent guide](AGENTS.md) · [Toolchain setup](tools/TOOLCHAIN.en.md)
- [Evidence archives](EVIDENCE-ARCHIVE.md) · [Offline review](OFFLINE-REVIEW.md) · [Targeted recovery](RECOVERY-PIPELINE.md) · [Pre-report workflow](PRE-REPORT-WORKFLOW.md)
- [Optional plugins and companion tools](COMPANION-TOOLS.en.md) · [Architecture](ARCHITECTURE.md) · [Changelog](CHANGELOG.md)
