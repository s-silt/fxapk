# Built-in capabilities, dependencies and companion tools

*中文: [COMPANION-TOOLS.md](COMPANION-TOOLS.md)*

fxapk requires Python 3.11+ and the runtime dependencies in [pyproject.toml](pyproject.toml).
The package includes static analysis, reports, evidence packages, Phase-2 review, enrichment
adapters and probes. Credentials, devices and external executables require local configuration.

## What ships

| Included | Additional requirements |
| --- | --- |
| Static analyzers, rules, HTML/JSON, optional PDF, CSV and letter outputs | Evidence inputs; a local Chrome/Edge/Chromium for PDF |
| Enrichment adapters for `analyze`, `case close` and `enrich batch` | Service credentials, entitlements, query authorization and budget |
| Dynamic orchestration, built-in hooks and 8 Frida probes | adb, a rooted device, tcpdump and the Frida/mitmproxy tools required by the selected mode |
| Corpus, Phase-1 packages and Phase-2 CLI | Case/corpus storage outside the worktree; human review |
| `intake-fetch`, `evidence-review`, `recover-runtime` and recovery observer scripts | Saved inputs, a compatible fxfetch CLI and the `review` extra; JADX and authorized device tools as required |

Core code is MIT-licensed; original PSL data is separately MPL-2.0, with notices at [fxapk/rules/THIRD_PARTY_NOTICES.md](fxapk/rules/THIRD_PARTY_NOTICES.md). Local CDN edge or tenant hints, passive `bgp_topology` routing context, and unverified origin `candidate_review` summaries are neither Origin nor operator; protected Android cloud candidates are offline and redacted with no credential validation; the bounded offline UniApp/DCloud analyzer skips sensitive subtrees and redacts secret-like URL segments; the offline provider subpoena catalog separates verified official references from unverified leads; JA4 derived from available recorded ClientHello treats weak overlap as not the same actor.

The bundled `fxapk/dynamic/frida_probes/` contains `coldstart-config`, `objstore-config`,
`native-ssl`, `tls-keylog`, `sms-forward-outbound`, `mqtt-xmpp-im`, `telegram-mtproto` and
`push-c2-inbound`. Additional probes, MCP servers, custom spreadsheets and messaging bridges
are not bundled. Bundled scripts do not install host tools or frida-server, or imply that every
probe runs automatically.

## Start offline

```bash
python -m pip install "fxapk"
fxapk analyze app.apk --offline --out out
fxapk digest out/app.json
```

Basic static analysis needs no JDK, device or API key. Analyzers with unavailable capabilities
may be skipped. Without `--offline`, `analyze` defaults to online enrichment and discloses target
identifiers to third parties and DNS; explicit `--offline --with-offline-artifacts` writes
`digest.json`, `provider-plan.json`, and eligible `letters/` drafts locally (never sent).
`analyze-web` reads saved HTML/JS/HAR and defaults to passive attribution enrichment; add
`--offline` to disable outward lookups (never fetches sample URLs), and `intake-fetch` stays
offline. The offline synthetic benchmark `python -m tools.bench_corpus_recall` generates isolated
synthetic fixtures in a temporary directory, emits JSON to stdout, reads no external corpus, and
makes no claim of real-world recall.

## Online enrichment and credentials

Use [.env.example](.env.example) for configuration names; keep actual secrets out of public files.
Ordinary analysis runs capability- and endpoint-gated basic enrichment. Shodan is limited to
bounded `case close` targets or `enrich batch`, not ordinary `analyze`. DayDayMap is built in
and records per-source outcomes. Products such as ThreatBook and WhoisXML also require checking
account access and explicit batch selection.

```bash
fxapk case source-catalog --category all
fxapk enrich inventory
fxapk enrich batch -t targets.txt -o enrich_out
```

The catalog and inventory do not query targets or prove account access. Batch defaults to dry-run;
add `--no-dry-run` only after checking targets, disclosure, permissions and budget. See
[USAGE.en.md](USAGE.en.md) for profiles, credential slots and coverage limits. Configuration is
not execution: distinguish `hit/no_record/failed/skipped/disabled`; failure is not absence.

## Optional dependencies and device tools

| Purpose | Configuration |
| --- | --- |
| Supported deep PCAP decryption | `python -m pip install "fxapk[pcap]"`; the `dynamic` extra also declares cryptography, not device tools |
| Targeted offline review and AArch64 emulation | `python -m pip install "fxapk[review]"`: pyelftools, Capstone 5, cryptography and Unicorn 2; excludes fxfetch/JADX/adb/Frida |
| Experimental linkage reranker | `python -m pip install "fxapk[ml]"`; independent-label and training gates still apply |
| jadx, adb, tshark, Frida and frida-dexdump | [Toolchain setup](tools/TOOLCHAIN.en.md) and [Python tool pins](tools/toolchain-requirements.txt) |
| Android UI plugin | Independent `fxapk-android-ui` (core 2.0.0+); external Android CLI, adb and an authorized device; see the [full guide](ANDROID-UI.en.md) |
| mitmproxy | A separate environment with explicit executable mappings, as described in the toolchain guide |
| Optional JADX structure backend | From a checkout of this branch/source, `python -m pip install ".[jadx]"` installs `tree-sitter` and `tree-sitter-java`; default remains regex, with API-only `structure_backend="tree_sitter"` optional and falling back (no public CLI flag) |
| Hermes bytecode static inspection | [fxapk-hermes](plugins/fxapk-hermes/README.md): explicit `fxapk hermes inspect local.hbc` (3-key host-only contract) and `analyze --hermes auto|off|required` (default `auto` when installed and HBC bytecode is detected), HBC v84–v99, local offline static bounded `python -I` worker; `derived-hermes` static candidates (`runtime_observed=false`) stay isolated from direct evidence; not published to PyPI (no plain PyPI install command), install from a published GitHub Release wheel or from source |
| Local read-only corpus MCP server | [fxapk-mcp](plugins/fxapk-mcp/README.md): local read-only stdio server started with `--corpus-root`, no network or writes, zero-write verified reuse of a pre-existing checkpointed derived SQLite index (`mode=ro&immutable=1`) with authoritative JSONL fallback; exposes eight redacted read-only tools (`corpus_match`, `evidence_slice`, `blocked_claims`, `five_layer_attribution`, `provider_roles`, `evidenced_actionability`, `subpoena_receipts`, `decode_provenance`) with strict allowlist projection, no raw targets/secrets/custody refs/paths, and fail-closed report-only receipt views; pair with a matching core checkout (tools needing newer core APIs return `unavailable` on older cores). Not published to PyPI; see its README for source installation |

Default capture/auto still require Frida. Explicit `capture --mode floor-only` needs no Frida,
but requires adb, device root and device-side tcpdump. Missing prerequisites can block a step;
not every command can degrade automatically. Use `fxapk selfcheck` for overall capabilities and,
when device inspection is authorized, `fxapk doctor --no-fix`. Selfcheck does not validate every
API key or account entitlement. Doctor repairs devices by default.

Recovery does not depend on enabling REA. The `proc_mem` backend needs adb/root; `frida` also needs compatible host/device Frida and an authorized observation window. Filesystem-event review is offline only. Unicorn supports AArch64 without dynamic linking or TLS segments. Missing dependencies yield `unsupported`, never automatic installation or proof of absence. See [the recovery pipeline](RECOVERY-PIPELINE.md).

## Export and external integration

PDF uses a local browser. Ordinary analyze reports a skipped PDF on failure; other formats are
written only if selected in `--fmt`. Origin-check projection failure has its own nonzero exit and
status receipt. Check actual artifacts. HTML/PDF, JSON, CSV and letters can contain raw values;
they are not sanitized publications. Digest redaction is also limited.

Custom MCP, XLSX and messaging bridges are not prerequisites for the core CLI. Integrations must
preserve report/attachment hashes, provenance, scope and review state; their success cannot replace
evidence gates. See the [pre-report workflow](PRE-REPORT-WORKFLOW.md) for legacy compatibility.
