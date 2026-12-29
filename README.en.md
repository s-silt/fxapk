# fxapk

Cross-platform Python CLI for forensic analysis: supports unified static analysis of Android (APK/XAPK/APKS), iOS (`.ipa`/`.app`/Mach-O/profiles), and Windows (`.exe`/`.dll`/`.msi`/portable `.zip`/directories), plus authorized device traffic and saved web evidence while preserving sources, attribution, and coverage gaps (no exe or GUI).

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

- **Offline static analysis & digest**: Statically analyze Android, iOS, and Windows samples without a device, check local setup, and generate compact `digest` summaries with sources, attribution chains, and coverage gaps.
- **Extended evidence & plugins**: See [USAGE.en.md](https://github.com/s-silt/fxapk/blob/master/USAGE.en.md) and companion guides for saved web evidence, lossless archiving, offline review, offline subpoena-return receipts, authorized capture, and optional plugins including read-only MCP views.

**New in 2.12:** Dynamic analysis opens a view-only scrcpy live mirror once a phone is connected (disable with `--no-mirror`), supported by `auto`, `capture`, `analyze --dynamic`, `batch`, and `ui run-plan`. See the [changelog](CHANGELOG.md#2120).

**New in 2.11:** Offline `upload-config` upload-configuration analysis (run automatically by `analyze` for APK/IPA), raw-DEX control-flow and derived method-body review for methods JADX failed on, ARM64 offline emulation checks of iOS initializer arguments, and a registered fixed Unicorn build for Windows x64; the check is unsupported on macOS. See the [changelog](CHANGELOG.md#2110).

**New in 2.10:** Origin-check error-page skeleton corroboration and passive TLS certificate template families in reverse-proxy clusters (completing C3), an NRD container build-time reference, per-split Hermes scanning for Split (`.xapk`/`.apks`) inputs with feature candidates feeding classification, fixed Go detection and string-scan budgets for large PE files, deterministic component order for single APKs, and the `tools/release_baseline_diff.py` release baseline gate; `meta.dex_decode_visibility` no longer contains `deobf_elapsed_ms`. See the [changelog](CHANGELOG.md#2100).

**New in 2.9:** Full-stack bounded parsing with isolated lazy readback for oversized `.ipa` and portable `.zip` archives, `is_edge_layer` five-layer attribution hardening, and `StageHub` plus six-module facade decomposition; zero-key `internetdb` online passive enrichment by default, `case close --incident-at` passive-DNS historical isolation (`historical_resolution_targets`), `registration_age` (NRD), `ct_related`, passive `JA4S+JA4X` reverse-proxy clusters, offline `origin_check_plan`, five-tier `meta.closure.provider_routing` lookup keys, and `device_clock_skew_ms` observation-window calibration; Split (`.xapk`/`.apks`) Hermes extraction, Windows desktop `.zip` Flutter AOT heuristic static fallback, Unity IL2CPP literal decoding, CompactDEX shared string-table reads, `PT_DYNAMIC` emulation, encrypted dead-drop envelope decryption, and OkHttp WebSocket frame observation; MSI companion DLL sideloading and string extraction, SFX overlay gaps (`pe_installer_overlay_unextracted`), `WIN-SCRIPT-PERSISTENCE` / PowerShell `-EncodedCommand` decoding, cross-platform cloud credentials, and `IOS-PAYMENT-SCHEME-HIJACK`; cross-platform `intake-fetch` (APK/IPA/EXE/MSI/ZIP) and `rea native` Mach-O extraction; local PE Authenticode verification (`pe_static.authenticode_verification`) and cross-platform strong-anchor clustering (`platform_anchors`, `feature_schema_version` 1.4). See the [changelog](CHANGELOG.md#290).

**New in 2.8:** Unified pure-stdlib cross-platform static analysis via `fxapk analyze` (zero `adb` probes on non-Android inputs; full unredacted local reports and letters, #411): iOS (`.ipa`/`.app`/Mach-O/profiles, #412), Windows PE32/PE32+ (.NET/Go/Rust/Electron ASAR/PyInstaller/Authenticode, #413), and Windows `.msi` (MS-CFB v3/v4, MSI tables, CAB `NONE`/`MSZIP`, `\x05DigitalSignature`), portable `.zip`, `.lnk`/`.url` shortcuts, and companion DLL sideloading detection (`WIN-DLL-SIDELOADING-PAIR`, `WIN-MSI-CUSTOM-ACTION-SCRIPT`, `WIN-LNK-SUSPICIOUS-LAUNCH`, #414). See the [changelog](CHANGELOG.md#280).

## Documentation

- **Usage & setup**: [USAGE.en.md](https://github.com/s-silt/fxapk/blob/master/USAGE.en.md) · [Toolchain](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.en.md) · [Agent guide](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **Evidence & workflows**: [Evidence archives](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [Offline review](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [Targeted recovery](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [Pre-report workflow](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **Plugins & companions**: [Companion tools](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.en.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **Project & notices**: [Architecture](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [Development](https://github.com/s-silt/fxapk/blob/master/DEVELOPMENT.md) · [Changelog](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [Third-party notices](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## Safety & privacy

Running `analyze` without `--offline` may use the network for passive enrichment; device commands require prior authorization. `digest` only partially redacts sensitive values, and reports, exports, or archives may contain originals; see [Privacy and output](USAGE.en.md#privacy-and-output). Outputs assist review—always verify primary evidence before drawing conclusions.
