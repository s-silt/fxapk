# fxapk

Python CLI for APK forensic analysis: extracts leads from samples, authorized traffic, and saved web evidence while preserving sources, attribution, and coverage gaps (no exe or GUI).

[中文](https://github.com/s-silt/fxapk/blob/master/README.md) · **English** · [CI](https://github.com/s-silt/fxapk/actions/workflows/ci.yml) · [Latest release](https://github.com/s-silt/fxapk/releases/latest) · Python 3.11+ · [MIT](https://github.com/s-silt/fxapk/blob/master/LICENSE)

## Quick start

```bash
python -m pip install fxapk
fxapk selfcheck --offline
fxapk analyze app.apk --offline --out out
fxapk digest out/app.json
```

Core package is published on PyPI; available optional plugin wheels (including `fxapk-hermes` and `fxapk-mcp`) and checksums are on [GitHub Releases](https://github.com/s-silt/fxapk/releases/latest).

## Core workflow

- **Offline static analysis & digest**: Analyze APKs without a device, check local setup, and generate compact `digest` summaries with sources, attribution chains, and coverage gaps.
- **Extended evidence & plugins**: See [USAGE.en.md](https://github.com/s-silt/fxapk/blob/master/USAGE.en.md) and companion guides for saved web evidence, lossless archiving, offline review, offline subpoena-return receipts, authorized capture, and optional plugins including read-only MCP views.

**New in 2.5:** `analyze` (ordinary passive static with JSON output, including default online and `--offline`, with no new networking) writes `digest.json`, `provider-plan.json`, and eligible `letters/` drafts locally by default without overwriting and never sent (pass `--no-companion` to disable and restore single-report overwrite; `--with-offline-artifacts` stays compatible and mutually exclusive with `--no-companion`); `--hermes auto|off|required` (default `auto`; runs offline in an isolated `python -I` subprocess when the optional `fxapk-hermes` plugin is installed and HBC bytecode is detected, compatible with default online analysis without triggering automatic enrichment, and explicit values exclude `--dynamic`) produces `hermes_analysis` metadata, query-stripped and credential-redacted `derived-hermes` static URL/host candidates (`runtime_observed=false`, isolated from direct evidence), and digest projection; `analyze-web` defaults to passive attribution enrichment (`--offline` disables network; `intake-fetch` stays offline); and the offline synthetic benchmark `python -m tools.bench_corpus_recall` (no claim of real-world recall). See the [changelog](CHANGELOG.md#250).

## Documentation

- **Usage & setup**: [USAGE.en.md](https://github.com/s-silt/fxapk/blob/master/USAGE.en.md) · [Toolchain](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.en.md) · [Agent guide](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **Evidence & workflows**: [Evidence archives](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [Offline review](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [Targeted recovery](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [Pre-report workflow](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **Plugins & companions**: [Companion tools](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.en.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **Project & notices**: [Architecture](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [Changelog](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [Third-party notices](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## Safety & privacy

Running `analyze` without `--offline` may use the network for passive enrichment; device commands require prior authorization. `digest` only partially redacts sensitive values, and reports, exports, or archives may contain originals; see [Privacy and output](USAGE.en.md#privacy-and-output). Outputs assist review—always verify primary evidence before drawing conclusions.
