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

**New in 2.8:** Unified pure-stdlib cross-platform static analysis via `fxapk analyze` (zero `adb` probes on non-Android inputs; full unredacted local reports and letters, #411): iOS (`.ipa`/`.app`/Mach-O/profiles, #412), Windows PE32/PE32+ (.NET/Go/Rust/Electron ASAR/PyInstaller/Authenticode, #413), and Windows `.msi` (MS-CFB v3/v4, MSI tables, CAB `NONE`/`MSZIP`, `\x05DigitalSignature`), portable `.zip`, `.lnk`/`.url` shortcuts, and companion DLL sideloading detection (`WIN-DLL-SIDELOADING-PAIR`, `WIN-MSI-CUSTOM-ACTION-SCRIPT`, `WIN-LNK-SUSPICIOUS-LAUNCH`, #414). See the [changelog](CHANGELOG.md#280).

**New in 2.7:** Full Frida 17 compatibility and Android 16 KB page/ELF alignment checks; cross-platform WebRTC/RTC takeover and commercial RTC AppID/TURN analyzer; Dead-Drop (T1481.001) with HTML peeling, DoH/TXT bootstrap discovery, and `uni-app x` DEX fallback extraction; pure-stdlib DEX string deobfuscation and Root `eCapture` zero-injection TLS/QUIC capture backend; passive `JA4S`/`JA4X` (bounded TCP server handshake reassembly and QUIC `server in` Initial decryption, strictly omitting fabricated TLS 1.3/QUIC cert hashes while preserving `evidence-admission/1` corpus compatibility) plus authorized-active TLS 1.3/QUIC server fingerprinting (`wrap_bio` refusal shapes, single-packet QUIC Initial, and target-vs-random SNI differential). See the [changelog](CHANGELOG.md#270).

## Documentation

- **Usage & setup**: [USAGE.en.md](https://github.com/s-silt/fxapk/blob/master/USAGE.en.md) · [Toolchain](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.en.md) · [Agent guide](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **Evidence & workflows**: [Evidence archives](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [Offline review](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [Targeted recovery](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [Pre-report workflow](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **Plugins & companions**: [Companion tools](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.en.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **Project & notices**: [Architecture](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [Development](https://github.com/s-silt/fxapk/blob/master/DEVELOPMENT.md) · [Changelog](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [Third-party notices](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## Safety & privacy

Running `analyze` without `--offline` may use the network for passive enrichment; device commands require prior authorization. `digest` only partially redacts sensitive values, and reports, exports, or archives may contain originals; see [Privacy and output](USAGE.en.md#privacy-and-output). Outputs assist review—always verify primary evidence before drawing conclusions.
