# fxapk command and data conventions

[Project overview](README.en.md) · [中文](USAGE.md)

Full flags: `fxapk --help`; if `fxapk` is not installed as a command, use `python -m fxapk.cli`.

## Command table

This reference lists public core top-level commands and groups. Use each entry’s `--help` for subcommands and flags. Optional plugin entries require separate installation; hidden compatibility entries need not be listed.

| Goal | Command |
|---|---|
| Analyse a sample (APK / IPA / EXE / MSI / ZIP; **online by default** for attribution) | `fxapk analyze app.apk --out out` (supports Android APK/XAPK/APKS, iOS `.ipa`/`.app`/Mach-O/profiles, and Windows `.exe`/`.dll`/`.msi`/portable `.zip`/directories; zero `adb` probes on non-Android, `--dynamic`/`--extra-dex` exit 2); add `--offline` for no network; deep enrichment supports `--deep-enrich/--no-deep-enrich` (auto-enabled with two-phase jurisdiction gating under `--mode authorized-active` or configured explicit deep-enrich API keys); ordinary passive static analysis with JSON output—including default online and `--offline`, with no new networking—writes `digest.json`, `provider-plan.json`, and eligible `letters/` drafts locally by default without overwriting and never sent; add `--no-companion` to disable default companion outputs and restore legacy single-report overwrite semantics; `--with-offline-artifacts` remains supported and is mutually exclusive with `--no-companion` |
| Authorized online retention of HTTP redirects and responses (no JS execution; add `--follow-cross-host` for per-hop SSRF-guarded cross-host redirects) | `fxapk capture-web https://example.invalid/start --authorized --out private/capture.har` |
| Analyse saved HTML/JS/HAR (**passive attribution by default**, never fetches sample URLs) | `fxapk analyze-web <dir> --out out`; supports `--enrich all\|attribution-only\|offline` and `--deep-enrich/--no-deep-enrich`; add `--offline` for no network |
| Ingest a saved fxfetch task archive offline | `fxapk intake-fetch <ZIP> --fxfetch <trusted-local-CLI> --out <new-directory>`; optionally add `--review-manifest <manifest>` |
| Check APK and IPA upload destinations offline | `fxapk upload-config sample.ipa --peer other.ipa --output review.json` or `fxapk analyze sample.apk --offline --upload-config`. See the [review guide](UPLOAD-CONFIG.md). |
| Review supplied targeted evidence | `fxapk evidence-review <manifest> --report <existing-report.json> --out <new-directory>`; `--report` is optional |
| Authorized targeted DEX/JNI recovery | `fxapk recover-runtime [<plan.json> \| --package <pkg>] --out <new-directory>`; supports automatic package PID/APK/maps recovery or explicit JSON plan |
| Batch | `fxapk batch <dir>` |
| Full pipeline (dynamic runs only on a rooted device; **modifies the device**) | `fxapk auto app.apk --out out` (defaults `--auto-bypass` and `--android-ui`, supports `--antidetect off\|java\|native\|both`, `--tls-backend auto\|frida\|ecapture`, `--deep-enrich/--no-deep-enrich`, and `--strict-unmodified-closure`; add `--strict-case` for the acceptance gate, exit 0/5/6 = complete/partial/failed) |
| Multi-source lookups and five-layer attribution on an existing report | `fxapk case close out/app.json [--incident-at <time>] [--strict-unmodified-closure]` |
| Ingest an offline subpoena return into an exclusive new report (Linux/Windows; hash-bound seal verification with conditional closure promotion when chain and gates complete) | `fxapk case ingest-return out/app.json return-manifest.json --out out/app-return.json` |
| Freeze a Phase-1 evidence package | `fxapk case package out/app.json --case-id CASE-001 --producer analyst --out out/case-package.json` |
| Verify a package and reconcile against the out-of-worktree corpus (dry-run by default) | `fxapk corpus reconcile out/case-package.json --corpus <dir> [--apply]` |
| Phase-2 review record | `fxapk case review out/case-package.json --reviewer reviewer --status accepted --gate-receipt phase2/gate-receipt.json --out out/case-review.json` |
| View the four states side by side | `fxapk case status out/case-package.json --review out/case-review.json` |
| One-page digest (**redacted by default**; requires a top-level JSON object report, non-objects exit 1 before output) | `fxapk digest out/app.json`; add `--no-redact` for raw values |
| Review evidence and recipients offline | `fxapk report-review out/app.json --compare old/app.json --out review.html`. Omit `--compare` for a single report. Use `--format json --package-id ID` for candidate references. Both formats contain raw values and require a new file. |
| Android UI screenshots, layouts and fixed actions (optional plugin) | `fxapk ui --help`, see [ANDROID-UI.en.md](ANDROID-UI.en.md) |
| Capture traffic on a device | `fxapk capture <package>` (supports `--mode`, `--antidetect`, and `--tls-backend auto\|frida\|ecapture`) |
| Device health check | `fxapk doctor --no-fix` checks only; `fxapk doctor` **makes repairs** (installs frida-server / CA) |
| Environment self-check (`--offline` / `--no-probe` skip outward connectivity and adb device probes; installed `rea`/`ebpf` plugins are enabled by default and can be opted out via `--disable-rea`/`--disable-ebpf` or `FXAPK_DISABLE_REA=1`/`FXAPK_DISABLE_EBPF=1`) | `fxapk selfcheck --offline` (default `--online --probe`) |
| Batch target lists (default `--dry-run` only estimates quota; `--resume` supported) | `fxapk enrich batch -t targets.txt -o enrich_out` |
| Report ingest / cross-version regression / reverse lookup / shared build environment | `fxapk corpus add out/app.json` / `regress` / `seen <value>` (optionally `--by sign_sha256\|so_sha256` or another field) / `shared-build-env` (all need `--corpus <dir>`) |
| Cross-case candidates (raw values; scores are not probabilities) | `fxapk corpus link-candidates --corpus <dir> [--model <model.json>]` |
| Label validation / offline evaluation / duplicate-anchor discovery (aggregate output; discover emits no raw values by default) | `fxapk corpus link-labels-validate --labels <jsonl>` / `link-evaluate` / `link-discover` |
| Explain a candidate / anonymous relationship graph | `fxapk corpus link-explain <SHA> <SHA>` / `link-groups` (default `--evidence-values omit`) |
| Training gate / experimental reranker (model writes only outside the worktree; both need `--labels` and `--corpus`) | `fxapk corpus link-readiness --labels <jsonl>` / `link-train --labels <jsonl> --model-out <model.json>` |
| Export CSV / diff / JSONL | `fxapk export out/app.json` / `fxapk diff a.json b.json` / `fxapk jsonl out/app.json` |
| JADX usage locations, call paths, family comparison | `fxapk jadx usage <value> --jadx-cache-root <cache> --apk-sha256 <sha>` / `jadx callpath` / `jadx compare <a.json> <b.json> --jadx-cache-root <cache>` |
| DEX string-reference query and import (optional fxapk-asc isolated worker) | `fxapk dex query` / `fxapk dex import`, see [plugins/fxapk-asc/README.md](plugins/fxapk-asc/README.md) |
| Flutter AOT static analysis (optional plugin, offline container) | `fxapk flutter capabilities` / `analyze` / `query` / `attach`, see [plugins/fxapk-flutter/README.md](plugins/fxapk-flutter/README.md) |
| Flutter string counts (Windows fixed local volumes, [setup](#flutter-and-hermes-setup)) | `fxapk flutter unicode-coverage libapp.so`, no container required |
| Hermes static inspection ([setup](#flutter-and-hermes-setup)) | `fxapk hermes inspect local.hbc` or `fxapk analyze sample.apk --hermes auto --out rn-out` |
| Recognition line (read-only/offline; exit 4 when the promotion gate fails) | `fxapk recognize reanalysis` / `labels validate` / `split build\|validate` / `evaluate` / `sideload` / `seal-signer-baseline` |
| Evidence-request letter drafts (raw values; require human review; requires a top-level JSON object report, non-objects exit 1 before output) | `fxapk letters out/app.json --out out` |
| Derive a capture plan from a static report; does not capture traffic | `fxapk capture-plan --help` |
| Inspect, restore and replay lead decisions | `fxapk lead --help` |
| Lossless evidence archives and offline verification | `fxapk evidence --help` |
| Scan changes for sensitive literal values | `fxapk leak-scan --help` |
| Multi-signal resource and candidate origin check; plan by default, explicit authorization to execute | `fxapk origin-check --help` |
| Build a ledger from existing probe logs (raw output) | `fxapk probe-leads --help` |
| Extract a ledger from an existing PCAP (raw output) | `fxapk pcap-leads --help` |
| Enumerate date-derived configuration-channel candidates offline | `fxapk config-channel --prefix … --domain …` (see `--help` for the other options) |
| Retrieve configuration objects; execution requires explicit authorization flags | `fxapk config-probe --help` |
| Compare declared and observed port normalization | `fxapk port-normalize --declared <json> --report <report.json>` (see `--help` for the other options) |
| Merge verified web observations into a new derived report | `fxapk supplement-web --help` |
| Compatibility entry point; prefer `fxapk case phase2` | `fxapk phase2 --help` |
| Device unpacking; authorized devices only, help does not execute | `fxapk unpack --help` |
| Repackage/reinstall on an authorized device; help does not execute | `fxapk repackage --help` |
| Bounded checks (supports `tls`/`tls-random-sni` server JA4S/JA4X/refusal-shape, single-packet `quic` Initial, etc.); view help without executing | `fxapk probe-target --help` |
| Read-only offline addressing-chain evaluation | `fxapk addressing-evaluate <manifest.json> --out <result.json>`; verifies supplied hashes, missing independent labels remain unknown |

## Offline candidate review

| Review goal | Where to look |
| --- | --- |
| Archive-to-APK handoff | Saved handoff evidence; web observations are not device runtime evidence. |
| Same-target flow windows | The PCAP ledger's `flow_window_review`; incomplete coverage is not absence of activity. |
| Static APK candidates | The read-only query below; similarity does not replace the original APK SHA-256. |
| Order within a priority band | Advisory order in `digest`; gaps and attribution stay unchanged. |

    fxapk corpus cross-view-candidates runtime-report.json --corpus evidence-corpus --limit 10

Use a redacted runtime report. The default does not open saved static reports. Use `--stored-reports` explicitly to read hash-bound local reports. MCP reads redacted summaries; it does not run PCAP review or corpus matching. For an offline synthetic benchmark, run `python -m tools.bench_corpus_recall` (generates isolated synthetic fixtures in a temporary directory and prints JSON to stdout; reads no external corpus and makes no claim of real-world recall).

## Read file coverage gaps

In a JSON report, `reason: decompression_budget` under `meta.file_read_visibility` means the cumulative decompression budget was exhausted and that file was not read. It does not mean the file is corrupt or that nothing was found; check the corresponding source in `visibility`. Some isolated read failures also have an optional `diagnostic` field. Older reports may not contain it. For sources already marked partial, `digest` and HTML show how many files were skipped before reading because the cumulative budget was exhausted, without showing paths. Files that hit a decompression limit during reading (`actual_decompression_limit`) are not included in that count. If a trimmed report falls back to a previous snapshot for a source, it keeps the historical notes and does not recalculate the count from the remaining entries. A read-only view also preserves an existing count; it changes only when that source is reassessed from the current evidence.

The bounded offline UniApp/DCloud analyzer reads only `manifest.json`, `app-service.js`, and `__uniappservice.html` under `assets/apps/__UNI__*/www/` within file-count, node, per-file, and total byte budgets; it traverses configuration subtrees within those bounds and preserves full URL paths and query parameters (while rejecting authority userinfo `@`, malformed URLs, and unsafe control characters), and over-budget, unreadable, or encrypted inputs emit explicit coverage gaps. For compiled `uni-app x` APKs (UTS compiled to Kotlin/DEX without `assets/apps/__UNI__*/www/`), it inspects only in-memory DEX strings (zero extra ZIP member reads) for `io.dcloud.uniapp` / `uts.sdk.` markers and extracts `__UNI__` AppIDs (emitting actionable DCloud `CONFIG_KEY` leads), `uniCloud` spaces/endpoints, `uts.sdk.modules.*` modules, and business URLs. The `remote_config` analyzer scans DEX strings, bounded APK text assets, bounded native `.so` strings, and `WebContext` files plus HAR bodies to detect dead-drop resolver URLs (MITRE T1481.001: GitHub raw/Gist, Gitee raw, Telegraph, Pastebin raw, and explicit object paths on OSS/COS/OBS/Qiniu/Upyun/S3/R2) as well as custom DoH (`/dns-query`) and DNS-TXT bootstrap channels (`DEAD-DROP-DOH-TXT-BOOTSTRAP`); domestic dead-drop platforms emit actionable `REMOTE_CONFIG` leads routed directly to corporate recipients in `fxapk letters`, and `--online --mode authorized-active` fetches and peels HTML dead-drop pages and multi-layer payloads into `Endpoint(source="remote-config")`, decrypting encrypted dead-drop envelopes with runtime live keys or static `crypto_recipe` before secondary extraction; Unity IL2CPP `global-metadata.dat` literal tables are also decoded within an 8 MiB / 100,000-entry budget to feed single valid network URL literals as endpoints (`meta.unity_il2cpp_literals`). The offline provider subpoena catalog (`fxapk/rules/provider_subpoena_catalog.yaml`) separates verified official references (offline catalog entries with review dates and no external links) from unverified leads; letter checklists cover positively observed edge/hosting roles and matched cloud-credential provider recipients. Source visibility uses declarative rules and monotone worst-gap reduction, treating zero signal as `unknown` (unassessed) rather than complete while preserving confirmed prior gaps.

## Compare two saved reports

`fxapk diff old.json new.json` compares two saved reports without analyzing either APK again. For leads, endpoints, and findings, read `comparison.status` before interpreting `added`, `removed`, or `changed`:

- `compared_report_values`: both reports contain a valid list. An explicit `[]` means the report recorded an empty list, not that the analyzed app lacks those items.
- `not_compared`: at least one report is missing that field or has an invalid list. Existing scripts can still read the diff lists and counts, but should check the status first. Zero counts here do not mean “no change.” The `old` and `new` states tell you why.

For each report, `diff` checks both `package_name` and `meta.package_name`. If one field is missing, the other can supply a valid name for older reports; if both are present, they must both be valid and match exactly. An omitted `meta` makes `meta.package_name` missing. A present `meta` must be a JSON object: `null` or any other non-object value makes the package identity invalid even if the top-level name is valid. An explicit null, blank, placeholder such as `unknown`, or malformed name is invalid, not missing.

The command warns on stderr when two reports have different unambiguous package names, names conflict within either report, or a package record is invalid but at least one valid name is present. Such differences are report content, not version changes in the same app. These warnings do not include the recorded names or change the default stdout JSON.

Both modes return `leads.changed` for matched `(category, value)` pairs. Moving a request from one recipient to another leaves additions and removals at zero and increments `summary.leads_changed`. Read `fields.where_to_request` for the two values and their field states. A recipient change does not establish operator identity.

- Compare `old` and `new` with `old_effective` and `new_effective`. Each side applies its own evidence scope, admission and upload receipts. Inspect `fields.effective_advice`, `evidence_admission` and `signals` for the basis of a change. Reports are read-only. Entries in `added_effective` and `removed_effective` follow the corresponding original rows.
- Duplicate keys require an unambiguous match on observation coordinates. Remaining conflicts retain both sets of rows in `leads.incomparable`. The summary counts groups. `leads.accounting` counts paired, one-sided and incomparable rows per side. `context` retains available sample, revision, blocked claims and observation window data separately.
- In `corpus regress --json`, each sample's `lead_changes` includes additions, removals, promotions, demotions, recipient changes, lost eligibility and incomparable groups. Its `items` use opaque identifiers and field names. Equal numbers of promotions and demotions still appear by default. Failed report checks and conflicting version provenance yield `null`. Use `--all` to include unchanged samples. Run `diff` locally on the two reports for unredacted values.

Use `--report-details` to include the fields below. Without it, the top-level keys stay unchanged.

`manifest_declarations` compares numeric `min_sdk` and `target_sdk` values read from reports whose unambiguous package names match. Each field is evaluated separately. If either side lacks a reliable number, or its Manifest is untrustworthy (for example, APK validation failed), the field is `not_observed`. Even a recorded number from that side is not compared, and no default is substituted. Matching package names do not prove matching signers.

`analysis_notes` lists failures and skips recorded by each report, without free-form error messages. `not_recorded` means no analyzer status was recorded; `invalid` means the status records are unusable. These notes neither certify list coverage nor change any counts or deltas.

`coverage_observations.java` shows what JADX covered in each report, separately from analyzer execution. It emits stable reason codes, such as partial output (`producer_partial`), file-count limit (`scan_limit_hit`), per-file truncation (`source_file_truncated`), a Java file read failure (`read_failed`), or incomplete cleanup (`cleanup_incomplete`), not raw diagnostics. A DEX input read error (`producer_dex_input_read_error`) or Java source save error (`producer_java_save_error`) requires corroboration from the same owned run and can appear in partial or timed-out coverage. The two file-level codes appear only for partial coverage when the receipt’s scan counters corroborate them. An older report without a coverage receipt that only records JADX success is `unknown`. This does not change endpoint differences or certify exhaustive coverage.

## Privacy and output

`digest` provides limited redaction: sensitive-category values (including cloud `BACKEND_CREDENTIAL` as `provider:key=[REDACTED]`, secret/protected `CONFIG_KEY` as `key=[REDACTED]`, and URLs with `?`/`#`/`@`/`;`, including path matrix parameters) are redacted. URLs and fixed patterns for email addresses, domestic phone numbers, identity numbers and long digit strings are also redacted in lead text, finding titles and the visibility/closure/overseas_targets/control_chains projections (identifier fields such as `id`, `status` and hashes are kept as-is when the value contains only letters, digits and a few symbols and no Telegram bot token, unless it contains a phone-number (optionally prefixed with 86/+86), identity-number or 16–19 digit card-number shaped digit run, or an OTP key-value; a value that is entirely a well-formed hash, optionally prefixed with md5/sha1/sha256/sha384/sha512, is still kept as-is). Names, addresses, international phone numbers and other content without a fixed pattern are not guaranteed to be removed. `--no-redact` restores raw values.

`offline_model_review` is an optional section for human review in `digest` and successful MCP `blocked_claims` and `five_layer_attribution` responses.

- RD6 shows the saved calibration status `ok` or `unavailable`. RD8 shows `available`, `no_prefixes`, `unavailable_dex_blind`, or `unavailable_prefix_scan`. Only `available` includes a count of recorded prefix candidates, capped at 32. `no_prefixes` appears only alongside another advisory.
- RD9 counts domain candidate and exemption flags in the first 2,000 endpoint entries. RD11 counts review hints in the first 128 certificate records. Truncated counts cover only the entries scanned. Certificate identity checks still rely on `sign_sha256`.
- RD10 uses a standalone archived-response classifier and has no persisted report field.
- The RD7 ranker remains opt-in for synthetic evaluation.

Protected cross-platform (Android / iOS / Windows) cloud/SaaS exact-key credentials are extracted offline without credential verification; local `report.json` and `letters` retain raw values with corporate provider routing, while default `digest` and read-only MCP views always redact them to `provider:key=[REDACTED]` / `key=[REDACTED]`.

Cross-platform WebRTC screen-share and commercial RTC evidence extraction (`rtc_screen_share`, covering APKs and `analyze-web` HTML/JS/HAR bundles) follows the same boundary: commercial RTC keys (`provider:key=value`, `CONFIG_KEY`) and hardcoded TURN relay credentials (`webrtc_turn:<host>=<user>:<pass>`, `BACKEND_CREDENTIAL`) remain raw in local `report.json`, HTML, CSV, `letters`, and `digest --no-redact` with corporate legal-entity routing, while default `digest` masks TURN credentials to `webrtc_turn:<host>=[REDACTED]` and ZEGO `app_sign` to `zego:app_sign=[REDACTED]` and projects only secret-free counts in `rtc_screen_share`.

These outputs preserve sensitive values and need separate review: `jsonl`, `diff`, `lead show/restore/replay`, `corpus events/ls/seen/shared-config/shared-native/shared-build-env/link-candidates`, `probe-leads`, `pcap-leads`, `export` CSV, HTML/PDF, letters, corpus records, `case_correlation.json` and `report.json`. `corpus link-discover/link-explain/link-groups` default to `--evidence-values omit`; explicit `--evidence-values raw` restores values. `link-labels-validate/link-evaluate/link-readiness/link-train` emit aggregates only. Archives can also contain source-directory paths; compression neither redacts them nor authorizes third-party transmission.

## Evidence archives

`fxapk evidence pack <directory> --out evidence.zip` defaults to ZIP64/Zstd level 6; use `--compression deflate` for older tools. `evidence verify` streams all members; `evidence extract --out <new-directory>` restores original bytes. Original manifests, SHA-256 values and package IDs remain unchanged. The storage index establishes internal consistency, not provenance or case closure.

`capture`, `recover-runtime`, `intake-fetch` and `evidence-review` accept `--archive-out <new-ZIP>` instead of `--out`, with optional `--archive-compression deflate`. Archiving preserves partial/failed business states. Only this run's staging directory is cleaned after successful publication and verification; failures retain evidence and a receipt.

Use `archive.zip::relative/member` for verified member reads. `evidence-review <ZIP> --archive-member replay-plan.json` replays retained inputs; `intake-fetch <ZIP> --archive-member saved-task.zip` consumes an embedded task. `evidence analyze <ZIP> --member sample.apk --out <new-directory>` runs the existing offline analyzer. PCAP and socket/UID commands and the runtime reader API also accept member references. `evidence case-verify` and `corpus-add` temporarily extract the full archive and retain existing package/corpus gates. Zstd uses method 93: Python 3.11–3.13 installs `backports.zstd`; 3.14+ uses the standard library. Archives may contain raw evidence and source paths; ACLs, alternate streams and xattrs are not preserved. See [EVIDENCE-ARCHIVE.md](EVIDENCE-ARCHIVE.md) for limits and compatibility.

## Saved web evidence

Saved web evidence accepts `--evidence-handoff <JSON outside the evidence directory>`.
The `fxapk.web-evidence-handoff.v1` contract binds original file hashes/sizes,
capture provenance, HAR entries, and upstream coverage gaps. Text offsets use decoded
codepoints; HAR body offsets also carry an entry JSON pointer, not a raw-byte coordinate.
Truncation, ignored TLS verification, unknown request associations, and rendered DOM
remain review signals. A matching hash proves neither authenticity nor target-app attribution.
See `meta.web_capture_visibility` and `meta.web_evidence.handoff` for the full boundaries.

Offline dual-plane sideload assessment: correlate a saved offline web report and an offline APK report with `fxapk recognize sideload --web-report web.json --apk-report app.json --out sideload.json` (optional `--apk`, `--handoff`, `--binding-mode declared-pair`, `--signer-baseline`, `--install-source-receipt`). By default, `primary` requires L1 delivery-hash or L2 exclusive registrable-origin verification; `declared-pair` manual pairing caps at `review` and never emits `primary`. `fxapk intake-fetch` (with optional `--sideload-signer-baseline`) also emits a top-level `sideload_assessment` block in `intake.json`, degrading cleanly to `degraded` when inputs are unavailable. To build a canonical SHA-256-sealed signer baseline offline without leaking local paths or filenames, run `fxapk recognize seal-signer-baseline --input <APK-or-dir> --out baseline.json` (verifies V2/V3/V3.1 ProofOfRotation lineage, Verity digests, and `.apks`/`.xapk` containers; rejects Android Debug, AOSP public test keys, and unlinked multi-signer conflicts by default; supports `--merge-baseline`, `--allow-partial` exit 5, and `--allow-test-signers` for local test fixtures only).

Large offline parsing: plain PCAP files of at least 32 MiB and offline WebContext HAR input totalling at least 16 MiB are parsed automatically in an owned child process, with no new flags. A failed check yields no unverified parsed payload and no in-process fallback; example reasons include `memory_limit_unavailable` (e.g. macOS), `output_drain_unverified` and `cleanup_failed` (timeouts and other resource failures have their own reasons). Archive-member PCAP reads are not covered.

`intake-fetch` invokes an independent compatible fxfetch CLI, verifies the saved ZIP and its copy, and analyzes web evidence and original packages (APK / IPA / EXE / MSI / ZIP; other kinds are recorded as `unsupported/package_kind_not_supported`) separately offline without revisiting URLs; same-archive config decoding, sideload assessment and cross-stage correlation still use APKs only. `--fxapk` selects the trusted local analyzer; `--timeout` defaults to 600 seconds (1–3600) for the shared subprocess and targeted-review budget (cleanup and publication can add wall time). Defaults bind to the current Python installation and disable device probing in offline children; source-only use without a matching console entry point needs `--fxapk`. Optional `--review-manifest` must match exactly one analyzed original package; otherwise review is explicitly `not_run`. Originals, logs, `intake.json` and `index.html` remain in a new directory. ZIP limit: 2 GiB; at most eight original packages, each at most 512 MiB (APKs take slots first; other kinds use the remainder). See [OFFLINE-REVIEW.md](OFFLINE-REVIEW.md).

`evidence-review` accepts SHA-256-bound inputs for `native/trace/filesystem/crypto/dex/jni/emulate/recover/acquisition` tasks. It writes task receipts, `review.json`, `feedback.json` and report/digest/HTML. Unverified dependencies leave dependent tasks `not_run`; independent tasks continue. The three new entry points exit `0/5/6` for `ok/partial/failed`; argument or initial input errors exit 2. These states do not establish closure or Phase-2 acceptance. Detailed receipts and logs may contain raw values. macOS memory-bounded stages return `unsupported/platform_memory_limit_unavailable` without spawning. Intake/recovery with no usable result is failed. Since source binding remains unverified, the current recovery chain with usable output is at most partial; exit 0 does not claim end-to-end runtime acceptance.

## Capture and probe records

**If capture reports a network restriction, first check where it appears.**

- **The host denies a connection.** The environment may restrict outbound connections, local loopback, and device access separately. fxapk options cannot change those permissions.
- **The device or app loses connectivity after capture starts.** Check the device's own connection first, then look for proxy startup, ADB forwarding, and proxy restoration in the capture logs. An empty capture does not prove the app made no network connections.
- **A third-party attribution lookup fails.** That does not mean capture failed. `auto --offline` disables online attribution enrichment, not the app's network traffic on the device. `capture` has no `--offline` option.

**Before capture:** `auto --no-fix` skips diagnostic fixes but can still install and run the app. `capture --mode floor-only` does not set a new proxy, but it may clear a device proxy setting that matches the fxapk default, even if it was set manually. Capture only on an authorized test device.

**Exit codes:** `capture` returns 1 for capture errors, 2 for skipped capture, and 3 for degraded capture. Archive errors are reported separately. For `auto --strict-case`, 0, 5, and 6 describe case closure. Report write failures can return 1; when `auto` reports a cancelled state, it returns 130.

**Optional offline routing snapshot:** Point FXAPK_BGP_SNAPSHOT to a local snapshot or use the default ~/.fxapk/data/global_bgp_cloud.v1.bin. selfcheck --offline reports whether it is unconfigured, ready, or failed validation. The snapshot is not bundled; its results are review leads, not proof of an origin or operator.

**Local static check without network or device probes:** Use `fxapk selfcheck --offline` or `fxapk selfcheck --no-probe`. Both skip all outward connectivity and `adb` device queries (`online-enrichment` and `device` report `disabled`), while still checking local executable paths and static metadata presence for optional Python extras (`extra:jadx/review/pcap/ml`) and optional plugins (neither checking version constraints nor importing/verifying runtimes).

- `recover-runtime` supports either an explicit JSON plan or `--package <pkg>` mode (resolving/optionally launching the target PID, pulling the base APK via `pm path` up to 256 MiB when `--apk` is omitted, auto-selecting `/proc/<pid>/maps` regions while excluding system/vendor/boot artifacts, and inventorying CompactDEX). It probes the device page size via `getconf PAGESIZE` (supporting 4 KB and Android 15/16 16 KB pages with a 4 KB offline/error fallback) for range alignment and `proc_mem` `dd` block reads. `proc_mem` reads selected pages without JNI observation; `frida` observes DEX/JNI. Limits remain 32 page-aligned ranges, 32 MiB total and 8 MiB per range, with process-start identity checks. Original DEX bytes feed `analyze --offline --extra-dex`, method validation and a real JADX subprocess. Reanalysis reads top-level `analysis_status`; later success never erases earlier failure. Requested `unpack` reanalysis failure returns error while retaining DEX files. See [RECOVERY-PIPELINE.md](RECOVERY-PIPELINE.md).
- The `no-proxy` observation round does not request TLS-verification changes. Preserve it,
  the original `floor-only` baseline and MITM rounds separately. OkHttp never replays
  request-body `writeTo()`; `not_read_non_interference` means unread, not empty. SQLCipher
  observes paths/keys without exporting through the application's connection;
  `not_attempted_non_interference` is not an export failure.
- `capture` and `auto` support `--tls-backend auto|frida|ecapture`: on ARM64 rooted devices with host `FXAPK_ECAPTURE_BIN` (preferred, pushed and SHA-256 verified) or pre-deployed `/data/local/tmp/ecapture` pinned via `FXAPK_ECAPTURE_SHA256`, eCapture captures kernel-level TLS 1.2/1.3 and QUIC traffic with zero Frida injection (auto-discovering bundled `libflutter.so`/`libcronet.so` under strict path validation and degrading gracefully when `extractNativeLibs="false"` keeps `.so` inside `.apk`). Teardown atomically pulls `ecapture.pcapng`, extracts `pcapng` Decryption Secrets Blocks (`TLSK`) into `out/tls.keys`, and feeds `tshark` HTTP/1.1, HTTP/2, and HTTP/3 decryption (with automatic `http/http2` fallback on older `tshark`) to emit `source="runtime-tls-decrypted"` endpoints. `doctor` probes eCapture as an informational non-critical check.
- Installation, triggering, dropped observations and truncation have separate receipts.
  Java bridge readiness does not confirm hook registration. Bundled and standalone Frida scripts maintain Frida 16/17 compatibility (preserving built-in `Java` on Frida 16 and avoiding missing-bridge deadlocks on Frida 17; `doctor` flags CLI vs. Python `frida` major-version mismatches across the 16/17 boundary and reports `java_bridge` status). Missing receipts stay unknown;
  an unavailable API or untriggered hook does not establish anti-analysis or absence of behavior.
- Probe-log import preserves the raw-byte hash, decoded-text hash, line and codepoint
  coordinates. Inputs over 8 MiB or 10,000 imported leads fail rather than silently truncate.
  Bundled event references bind the runtime report's exact read bytes and original array JSON
  pointer; distinct occurrences survive aggregation. Missing identities stay unavailable;
  hashes do not prove authenticity or target-App attribution.
- `meta.capture_safety_comparison` and its compact `digest.capture_safety` projection require
  the same original APK, foreground confirmation, explicit onboarding/network outcomes,
  matching declared action/initial-state/environment digests and hash-bound check artifacts.
  Outcomes are `inconclusive`, `reported_regression`, `baseline_failed` or
  `no_reported_regression`, never proof of causality or universal non-interference.
  Capture completion is not onboarding success; zero traffic is not network failure.
  No automatic app-data clearing or device-state reset is performed.

HTTP `messages[].ts` uses epoch seconds; Frida event timestamps use milliseconds.
Imported `observed_at` values use seconds, while `event_time_semantics` preserves the
producer unit. Unknown channels or invalid times remain unavailable. Handlers bind
each spawned PID and script hash before script loading; retry and late events retain
their original identity. Unbound PID/UID/script identity is never filled from the final
capture summary and carries `process_binding_missing`. Endpoints and events share a
bounded read and original hash; malformed or oversized reports are unavailable/partial,
not successful zero-finding reports.

## Passive resource profiles and batch enrichment

`enrich batch` can explicitly select `--providers fofa_profile,fofa_host,daydaymap_profile`. Dry-run first to verify the services, disclosure scope and budget, then add `--no-dry-run`. Search returns a bounded first page only and records reported totals, actual returns and coverage status; unknown totals, missing fields and permission failures do not mean "no assets". Product, certificate and survey times help judge the service type; they cannot alone confirm a cloud instance, tenant or operator.

`--retain-responses` writes raw response bodies to `raw-responses/` in the output directory (they may contain sensitive content and are not redacted). Limits apply per target × provider call: 4 MiB per body, 32 MiB and 256 bodies in total. Over-limit bodies keep only `bytes` and `sha256`, are marked `skipped`, and that source's retention is recorded as incomplete. A batch can use up to roughly targets × providers × 32 MiB.

Results append per target to `enrich.ndjson`; `enrich.csv` is a rebuilt projection. Response hashes are reconciliation anchors and normalized fields preserve bounded passive target evidence (target headers, cookies, dict fields, and target URLs) while scrubbing local `.env` enricher API credentials and provider error notes — not raw-response archives. After permission/quota errors and consecutive-failure breakers, the remaining targets of that run are marked skipped. `--credential-slot 2` supports Quake, DayDayMap and their profiles; it does not rotate credentials automatically.

When `https://fofoapi.com` is configured, an HTTP 200 explicitly marked "official error message [-403] insufficient access permission" <!-- leak-scan: allow public relay API hostname required for provider-specific protocol compatibility -->
is recorded as `failed/upstream_permission_denied`; it cannot be used to declare the local relay key invalid.

After service recovery add `--recover-transient`: calls are spaced per source (`--provider-interval`, default 2 s); transient rate limits, timeouts or resolution failures get at most one retry per source (`--retry-delay`, default 15 s); Retry-After over 60 s defers; authentication, permission and quota errors are not retried. The original failure and the retry are recorded separately — recovery does not erase historical gaps.

Hunter reads the account's free balance before searching and reserves credits in a local ledger (`~/.fxapk/hunter-quota.sqlite3`, overridable via `FXAPK_HUNTER_QUOTA_DB`); the same account shares a daily 500-point cap by UTC+8 date, and an unknown balance or failed reservation stops the search. `FXAPK_HUNTER_CREDIT_MODE=free_only` returns `disabled / free_only_billing_unverified` before any request. Account configuration: [.env.example](.env.example).

- Enrichment separates query execution time, uninterpreted provider time fields and source
  family. Shodan and InternetDB are not independent corroboration. Request candidates include
  service roles, identifiers, event windows/timezones, records to obtain and verification
  questions. An edge provider may supply account/domain/origin bindings without being the
  Origin or App operator. Legal channels and historical relationships remain unverified.
  `digest.closure.request_targets` is bounded; consult full closure and source receipts for decisions.
- Offline rule coverage uses a pinned Public Suffix List (`===BEGIN PRIVATE DOMAINS===` for offline provider-suffix labelling, separately under MPL-2.0) and cdncheck-style offline corroboration of locally maintained canonical Aliyun/Tencent CDN facts (no generated IP/CIDR feeds); see [fxapk/rules/THIRD_PARTY_NOTICES.md](fxapk/rules/THIRD_PARTY_NOTICES.md). Local CDN or tenant hints are not Origin.
- Passive routing enricher `bgp_topology` queries RIPEstat and PeeringDB for IP endpoints only (up to 14 requests per endpoint; skipped under `--offline`). It runs only in `case close` and `enrich batch` (ordinary `analyze` records `deferred_case_close`), and only when both origins are explicitly configured in `FXAPK_HTTP_RATE_LIMITS`. Results project into a separate `network_topology` layer outside five-layer attribution and closure gating (see [Cross-stage evidence contract and the four states](#cross-stage-evidence-contract-and-the-four-states)).
- `case close --incident-at <epoch seconds|YYYY-MM-DD|ISO time>`: passive-DNS historical IPs of a domain go into the separate slot `meta.closure.targets[].historical_resolution_targets`, never into `dns.ips`, `resolved_ip_enrichment` or `resolved_ips`. Each source record is judged on its own: only `first_seen ≤ incident ≤ last_seen` with the window not earlier than the RDAP registration date counts as case evidence; `last_seen`-only records (e.g. VirusTotal) stay batch references; pre-registration holders and known intercept nodes are dropped. Historical targets are always capped at `partial` and never fill the service-operator layer. The same step adds `registration_age` (integer seconds from RDAP creation to the signing certificate `not_before`; within 30 days sets `short_lived_nrd`), `ct_related` (crt.sh co-certificate hostnames not yet in the report), `meta.closure.reverse_proxy_clusters` (≥2 non-named-edge IPs sharing the passive JA4S+JA4X pair; review only, never written into edge attribution) and `meta.closure.origin_check_plan` (offline, never executed origin candidates for targets that need an origin: non-edge historical IPs outside the current resolution and non-edge IPs sharing the TLS leaf key or HTTP title, with `origin-check` commands; `--mode authorized-active` lists commands for ports 8443/8080/2083/2087/8888 and `/favicon.ico` body comparison. The signing certificate `not_before` is a validity start, not a signing time; APKs carry no verifiable signing time).
- Local `letters/*.md` drafts end with an "observation window and clock calibration" section: earliest and latest evidence `observed_at` (UTC+8, whole seconds; otherwise "not recorded") and the device clock skew (`meta.device_clock_skew_ms`, device minus host in integer milliseconds, measured by `capture` from the round-trip midpoint of `adb shell date +%s%3N`; "not measured" when the device lacks millisecond `date` or the read fails). The section is not part of `digest` and never gates closure. The provider directory adds generic checklists for push (`push_saas`: JPush, Getui, U-Push) and RTC (`rtc_saas`: Agora, ZEGO) services, all with unverified intake channels.
- Letters list verified two-way traffic windows for the same connection and matching source separately, with the capture round, runtime variant and UTC+8 times. Missing reference times remain missing. The report-wide clock offset does not shift these windows. Each draft shows up to 128 distinct windows. Use the review ID to find the remaining entries in `observations` in the `report-review` JSON.
- Provider routing: `case close` writes `meta.closure.provider_routing`, listing per target the provider and `lookup_keys` for ① registrar → ② authoritative DNS → ③ CDN/edge and serverless gateway → ④ object storage / payment / OV-EV certificate → ⑤ upstream hosting, plus `report_level` keys for remote-config buckets (including path-style `<regional endpoint>/<bucket>/`), payment merchant IDs (`mch_id=` / `sub_mch_id=` / `alipay_pid=`) and Apple TeamIDs. Tier ⑤ only uses `request_target` / `hosting_delivery` of non-edge IPs. It is lookup guidance only and never changes closure status or infers the operator. Tenant default domains of Tencent API Gateway, Aliyun Function Compute, Cloudflare Workers/Pages and Vercel are treated as provider lookup keys like CloudFront; Volcano TOS host-style buckets are recognised, and remote-config discovery adds Baidu BOS, CTyun ZOS, Volcano TOS and Kingsoft KS3. Closure Top-N selection prefers remote-config backends with a code consumer binding when runtime evidence ties.
- Windows and iOS static additions: MSI-embedded CAB files are checked for companion DLLs of the primary executable (`WIN-DLL-SIDELOADING-PAIR`; the install directory is not verified against the Directory table, so candidates carry `same_directory=unverified` and the finding is capped at MEDIUM); for directory, ZIP and MSI inputs the strings of the first two unsigned or differently signed companion DLLs join the evidence corpus (`sideload_strings_extracted`). NSIS / Inno Setup / 7z self-extracting overlays are recognised (not unpacked; coverage gap `pe_installer_overlay_unextracted`, visibility partial). Run-key, scheduled-task, startup-folder and service-creation commands in MSI CustomActions, `.lnk` arguments and bundled `.ps1/.bat/.cmd/.vbs/.js` files raise `WIN-SCRIPT-PERSISTENCE`; PowerShell `-EncodedCommand` payloads (any accepted abbreviation) are decoded and their URLs become endpoints. Cloud/SaaS credential recognition now covers iOS and Windows samples (web observations remain excluded); text resources add `.yaml/.yml/.toml/.env` and unpacked `asar/` members. iOS apps registering a payment app's own URL scheme (e.g. `alipays`, `weixin`) raise `IOS-PAYMENT-SCHEME-HIJACK`; app-ID SDK callback schemes do not.
- Extensionless text: members inside an iOS `.app` (excluding the main executable, `.framework/`, `.appex/` and `_CodeSignature/`) and inside Electron ASAR archives are admitted by content (no Mach-O/ELF/PE/ZIP/bplist/Hermes magic and no NUL in the first 4 KiB) and feed endpoint, cloud-credential, crypto and API-surface scans; extensionless ASAR binaries are skipped without counting towards `asar_binary_text_skipped`.
- Passive JA4 is computed only from complete recorded ClientHello messages, passive JA4S from complete TCP/QUIC ServerHello messages (excluding TLS 1.3 HelloRetryRequest), and passive JA4X from plaintext TLS <= 1.2 leaf certificate DER only (never fabricated for TLS 1.3 encrypted records or QUIC); all three provide weak descriptive corpus sharing only — never proof of the same actor.

## JADX index

The HTML visibility section and `visibility.java_scan` in `digest` show how many Java files JADX analysis read and enumerated. A count such as 2/3 refers to the enumerated Java files, not coverage of the whole APK. Even at N/N, the byte limit can truncate an individual Java file. Read it alongside the Java visibility status and gap notes. Older reports without reliable counts omit this value. If the run records that JADX could not read an input, the view does not claim complete coverage even if every enumerated Java file was read.

In `digest.jadx_index.comparison`, missing or invalid bucket counts are `null`, not zero; `total_regions` is calculated only when all four counts are recorded nonnegative integers.

Multi-index queries read `fxapk-jadx-index-map.json` at the cache root by default (or `--index-map`). Older 1.6 indexes keep postings only for the values selected when the index was built; `coverage=complete` does not guarantee coverage of new values, and queries also report `query_coverage`. New analyses run with `--jadx-cache-root` save bounded Java snapshots under `query-sources` for later queries on new values. Snapshots and the `--out` receipt contain controlled material — do not publish them. `callpath`'s `name_unique` only means the simple name is unique; it does not prove method binding. `jadx compare` similarity does not mean the same operator.

If an older run may have missed Java output, preserve its cache and report for review. Rerun the same APK with the updated version: `fxapk analyze <APK> --offline --jadx-cache-root <new-empty-cache-directory> --out <new-report-directory>`. If the original run used `--extra-dex`, add `--extra-dex <original-extra-dex-list>` and pass the same DEX files in the original order.

Before switching queries to the new directory, check that the new report has `meta.jadx_receipt.complete` set to `true`. Use `meta.jadx_index_key` to find `<index_key>/manifest.json` in the new cache. Verify that `dex_lineage` matches the original input record, including SHA-256 hashes and order for both APK DEX and extra DEX files. If the original inputs cannot be verified or one is missing from the rerun, the receipt describes this run only; it does not establish that the original evidence scope was recovered. Upgrading does not repair or invalidate the old index.

The Java scan, persisted index, and query source snapshots have separate coverage indicators: `meta.jadx_receipt.complete` in the report, `coverage` in the index manifest, and `meta.jadx_query_sources.coverage` in the report. Rely on the new directory for complete results within the relevant scope only after confirming that the original inputs match and the relevant coverage is explicitly complete. For `jadx usage`, also check the query receipt's `coverage` for the persisted index and `query_coverage` for the snapshot search; neither substitutes for the other. If the Java scan is marked `false`, any relevant coverage is `partial`, or a required indicator is missing, use the results you have without claiming to have recovered the original scope. Even when coverage is complete, no matches means only that none were found in the material actually observed; it does not establish absence.

From a checkout of this branch/source, optionally install `python -m pip install ".[jadx]"` for `tree-sitter` and `tree-sitter-java`. Regex remains the default; only the Python API exposes `structure_backend="tree_sitter"` with bounded regex fallback and no CLI flag.

## Clue evaluation

`recognize evaluate --task clue` keeps the v1 wire format and historical scores. Use `clue-v2` for strict joint hits, separate ownership errors and abstentions, typed subject and recipient identities, advice, and recall against independently listed targets. An undefined rate has a null value.

```bash
fxapk recognize clue-export --report report.json --out predictions.json
fxapk recognize evaluate --task clue-v2 --manifest split.json --labels labels.jsonl --split test_temporal_seen --params params.json --predictions predictions.json --report report.json --evidence evidence.json --gates gates.json --out score.json
```

Use `{"top_n":10,"layers":["gold_external","adversarial"]}` for parameters and numeric min/max rules such as `{"strict_joint":{"min":0.5}}` for optional gates. The export follows digest ranking. An admitted lead without an explicit validity prediction counts as a positive prediction. Ownership stays unknown unless expressly predicted. Manual candidates can still be scored. Gates require reproducible references to the frozen report and independently reviewed labels. Exit codes are 0 for success, 2 for bad input and 4 for a failed or ineligible requested gate.

Use `recognize clue-seal` before examining results and `recognize clue-pair` to compare frozen offline and supplemented runs. See [the evaluation protocol](DEVELOPMENT.md#线索评测协议). Keep the input files and detailed results local. Output paths must be new.

## Corpus

Every `corpus` subcommand needs `--corpus <dir>` or `FXAPK_CORPUS` pointing at a library directory **outside the git worktree**.

- Report content can be rebuilt into `manifest.jsonl`; human-confirmed cross-case links, quarantine state and ingest order live only in the non-derived `catalog.jsonl`. One report can bind multiple `case_id`s; ordinary queries exclude `quarantined` by default. For legacy/dev versions run `corpus versions` to audit first, then explicitly `corpus quarantine-version --apply`; the tool never deletes historical evidence automatically.
- After rules-v2, an older manifest without `repack_identity_verdict` makes `link-candidates` return `status=partial` plus `migration.next_action`; run `fxapk corpus reindex --corpus <dir>` to rebuild the projection (report bytes are not changed). If the field is still missing afterwards, that report was never evaluated and must be re-analysed with the current fxapk — "unassessed" cannot be rewritten as `unknown`.
- The case-level IOC index only accepts `Lead.source_refs[]` / `Endpoint.evidences[]` entries carrying at least one explicit `case_evidence` scope.
- Cross-platform subject anchors (manifest `platform_anchors`; older libraries need `corpus reindex`): an Authenticode signer only scores as a strong anchor when the signature verifies locally (the leaf key's signature over this image digest holds; chain trust and revocation are not checked); unverified signers, RD11 public-scaffold certificates and the signer / PDB of a sideloading host are zero-weight excluded evidence. PDB GUIDs, Go build identities (main module plus local `replace` targets and credential-like `-ldflags -X` fingerprints; public forks and version injections do not count; one derived from the same shared `.so` bytes does not count as a second family and is listed as `shared-native-component`), iOS TeamIdentifier / enterprise team, UDID-set hashes (skipped when the device list was truncated) and `建议调证`-grade merchant IDs each score as strong anchors. Enterprise teams, PDB, Go builds, UDID sets and merchant IDs shared across at least 4 unrelated sample groups and cases are capped at 49 as broad anchors. `passive_ja4` seen in 5 or fewer corpus samples adds weak support (4 per value, max 8) that unlocks no cap and does not count as a family; more common values are listed as `common-tls-stack` exclusions.
- The rule contract changed with the item above (`feature_schema_version=1.4`, pair features 1.3). The bundled RD7 calibration and ML challenger were retrained for the new contract on the synthetic benchmark (`real_case_ledger_used=false`); calibration only tunes the original 11 weights, while `build_identity` / `payment` / `device` (45) and `passive_ja4` (4 per value, up to 8) keep the fixed rule baseline. All caps are unchanged and `rank_link_candidates_advisory` remains advisory ordering only.
- `corpus migrate-catalog` moves the old `manifest.case_id` into `catalog.jsonl`: dry-run first, then `--apply`. **Migration is not reversible — back up the whole directory before `--apply`**: a manifest restored by `corpus restore` is re-materialized into the catalog immediately, and deleting `catalog.jsonl` by hand fail-closes the whole library.
- `corpus regress` treats an absent or null assessment in a legacy report as not assessed. It counts malformed assessments separately even if the other revision is unreadable, not as evidence of a change in the assessment; use `--all` to identify affected revisions for samples not shown by default. A previously usable assessment becoming unavailable (missing or malformed) still needs review. An absent blocked-claim list does not mean there are no blocked claims. Source reports are not modified. When verified JADX truncation contradicts a saved complete Java assessment, the comparison retains the blocked claims shown by HTML/digest; the index retains the saved fingerprint.
- `corpus reconcile` is read-only and lists the plan by default; `--apply` only adds immutable reports or merges case relations. Byte conflicts, quarantine records or package-hash changes exit non-zero. Phase 2 always consumes exact package hashes.
- Corpus query routing: `load_materialized_manifest` uses deterministic threshold routing (`DERIVED_INDEX_MIN_ROWS=256` by default): smaller corpora stream authoritative `manifest.jsonl` and `catalog.jsonl` directly in memory (avoiding per-invocation SQLite/WAL and ACL overhead), while larger corpora use the SQLite WAL derived index when supported; 50-row and 1,000-row corpora are verified byte-identical. Small-CLI timings were mixed, so no broad speedup is claimed.
- Passive JA4 / JA4S / JA4X matches indicate weak descriptive corpus sharing only (preserving `relation_index_version=evidence-admission/1` with common-stack suppression), never the same actor. For read-only local MCP stdio access to a corpus, see the optional `fxapk-mcp` plugin below (started with `--corpus-root`, no network or writes, zero-write verified reuse of a pre-existing derived SQLite index with authoritative JSONL fallback; optional plugins are not published to PyPI).

## Cross-stage evidence contract and the four states

Phase 1 produces the report, attachments and the immutable `case-package.json`; Phase 2 is read-only verification producing a separate `case-review.json` and must not overwrite Phase 1. A package requires three reproduction anchors: a 64-hex `sample_sha256`, a non-empty `tool_version` and a 16-hex `ruleset_digest`; a missing field or an `unknown` placeholder refuses the package.

- `package_integrity`: whether manifest, path boundaries and attachment hashes agree
- `analysis`: whether analyzers/pipeline ran completely
- `closure`: whether runtime, attribution and evidence-request targets are closed
- `review`: whether the exact package hash was accepted, change-requested or invalidated

The four states do not imply each other; after a report or attachment changes, old reviews show `stale`. `closure=complete` requires evidence on all five layers of the primary target (runtime, resource registration, BGP announcement, hosting/distribution, final attributed party); a target still fronted by a CDN with no origin located is not judged complete. A cached or exported `complete` claim also requires at least one purpose-admitted runtime contact evidence item per target under safe projection; this is a minimal consistency check and does not replace per-layer verification.

`network_topology` (in report attribution and `digest`, capped at 20 entries in digest; resolved domain child IPs use parent/child indices without echoing raw endpoints) is a passive routing reference and does not participate in closure; unconfigured or non-hit states do not gate closure. Reading conventions: `completeness=partial` does not negate `hit`, and a top-level `observed_at=null` indicates network-info has no documented observation timestamp; `observed_upstream` and `adjacent_presence` (`verification=observed_not_verified`) reflect AS-path adjacency observations and do not prove transit contracts; `facility_count`/`exchange_count` reflect PeeringDB public facility/IX presence for that ASN, not the target's physical location; ASN, IRR, and RPKI never identify the service operator.

When a closure origin layer carries `candidate_review`, unverified self-reported review metadata stays `status=no_verifiable_source` with unverified source binding and authorization; only references carrying a `check_id` or `observation_sha256` matching in-report `meta.origin_checks` / `active_observation` project `source_binding="report_bound"` with `candidate_matched` / `confirmed`. Letters attach the origin-review section only when the addressee matches an existing CDN/distribution provider without disclosing raw unbound candidate addresses.

Evidenced actionability (`assess_evidenced_actionability`), offline subpoena-return chains (`fxapk case ingest-return` → `meta.subpoena_return_chain`), and decode provenance (`meta.control_chains`, `meta.crypto_recipe`) follow fail-closed boundaries: actionability emits discrete readiness tiers (`blocked` / `insufficient_evidence` / `review_required` / `actionable_draft_ready`), never scores ownership likelihood, requires human authorization, and blocks legacy literal `=[REDACTED]` cloud credential markers; offline return ingestion (Linux/Windows) binds baseline report, local return-file SHA-256, and a canonical `claims_sha256` seal into an exclusively created new report, rejects raw manifest self-assertion fields (`SELF_ASSERTION_REJECTED`), enables next-hop draft generation via `confirmed_pending_hops` and parent-hop resolution by verified child returns (plus validated `resolved_operator` / `resolved_origin` updates), and conditionally promotes `partial -> complete` only when the entire chain is sealed/complete and all closure gates pass (tampered or unsealed records fail closed to `review_only` / `unverified`); decode provenance preserves canonical digests, closed-enum decode steps/algorithm shapes, attribution/truncation flags, and gap codes with `runtime_observed=false`, marks `javax.crypto.Cipher` and secondary recipes `decode_eligible=true` only when static key and deterministic IV/ECB/GCM parameters are complete (keeping dynamic/missing/ambiguous recipes `decode_eligible=false`), and omits keys, IVs, AAD, plaintext, URLs, member paths, and raw backends in redacted views.

Since report schema 1.2 every Evidence carries `scope`: `case_evidence` (direct evidence for the current case), `batch_reference` (batch/cross-case reference, review aid only — cannot be promoted to "recommend evidence request" or satisfy closure), `legacy_unspecified` (migrated old reports). This qualification gate applies to digests, evidence-request letters, IOCs, JSONL and HTML/PDF; `--only-investigate` excludes reference values. Closure goes through the same safe projection: a claimed `complete` with an empty target list is consumed as `failed`, and a target without explicit `case_evidence` can only be consumed as `partial`; Phase-1 packaging rejects a false `complete` outright. `evidence_scope` cannot be revoked with `lead restore/replay`.

Persisted JSON rejects `NaN` / `Infinity`; a failed write does not overwrite an existing report.

### Evidence sources and admission

In report schema 1.3, Evidence may carry `provenance`, `locator`,
`structure_status`, `reference_status`, `reachability`, and `suspicions`.
A stable `occurrence_id` is emitted only when real provenance and coordinates
are both available; legacy reports retain unknown/empty values rather than
inventing locations.

Admission is assessed per occurrence and purpose: `passive_enrichment`, `lead_priority`,
`closure_candidate`, `dex_query`, `model_summary`, and `corpus_relation`. Results are
`allowed`, `review`, or `blocked`; admitting one occurrence does not admit every reference
to the same value. Static candidates are not runtime observations or proof of business ownership.

### Two field groups not to confuse

- `visibility` (was the sample's content visible) vs `analysis_status` (did the tooling run healthy): every analyzer succeeding while the DEX is a stub and six conclusions cannot be made can both be true at once. `blocked_claims` names the conclusions that cannot be made; `next_actions` says how to close the gap.
- `repack_identity`: `self_built` still requires excluding public SDKs, packers and shared infrastructure; under `repack_suspected` the inherited vs added scope is unresolved and must be diffed against the official package of the same version. By default `repack_suspected` quarantines assets that may be inherited from the original vendor or SDKs (their advice is downgraded to `待核`, pending review) and selectively exempts only leads with explicit independent implant/C2 traits (such as `implant_attributed` provenance, RD8-isolated fork package prefixes that are neither brand nor SDK, decrypted encrypted remote-control configuration / `runtime-decrypted`, non-CDN bare public IPs, or explicit remote-control paths); `unknown` needs manual review. The tool only says "suspected re-signing", not "what was injected".

## Output

- `out/app.html` — single-file internal evidence view containing raw values; review separately before sharing
- `out/app.json` — full data; `report.meta.closure` holds the acceptance verdict, five-layer evidence, source coverage, gaps and next steps
- `case-package.json` / `case-review.json` — Phase-1 package and Phase-2 review record
- `--fmt pdf` exports PDF (needs local Chrome or Edge)

Output is written for agents: subpoena-relevant information goes into `evidence_to_obtain` / `notes` / `report.meta`, and `digest` condenses it into a low-token summary.

Both `digest` and `letters` require top-level JSON object report inputs; non-object JSON is rejected on stderr with exit code 1 before emitting or writing output. Offline runs (`analyze --offline`, `selfcheck --offline`/`--no-probe`) omit third-party attribution enrichment, `bgp_topology`, and live device checks, leaving those attribution/runtime layers unqueried or unavailable rather than closed.

## Parser budgets

DEX decoding reuses count, character and snapshot-size budgets. These limits do not
isolate parser processes; isolation is enabled separately through the settings below.
Loading main DEX, extra unpacked DEX, and split-bundle DEX members also runs bounded
pure-stdlib static string deobfuscation (StringFog `byte[]`/`byte[]` XOR, static keys,
Base64+XOR, inline `fill-array-data` byte-array XOR, and `<=3`-step inline arithmetic+XOR
loops tagged `inline_arith_xor` within a 10s / 65536-method / 16384-record per-APK budget,
at most 65536 code units and 64 inline candidates per method), merging standard
`DexStringRecord` items and reporting counts inside existing `meta.dex_decode_visibility`
without adding top-level `meta` keys. Over-long methods, wall-clock cuts,
method/record/candidate caps and unreadable or unsupported DEX are never skipped silently:
they are counted by reason in `meta.dex_decode_visibility.deobf_coverage_gaps` (with
`deobf_largest_skipped_code_units` and per-outcome method counts `deobf_methods_attempted` /
`_completed` / `_skipped` / `_interrupted` / `_truncated` / `_not_reached`; a method cut by the
deadline is interrupted, one whose results were cut by the candidate, recovered-record or
tracked-array cap is truncated, and neither is counted as completed), downgrade DEX visibility
to `partial`, and are listed in its reasons.
When several DEX coverage gaps apply at once, the visibility level still follows rule priority
while the reasons list every applicable gap once.

Parser process limits are opt-in. Set both `FXAPK_PARSER_TIMEOUT_SEC` and
`FXAPK_PARSER_MEMORY_MB`; `FXAPK_PARSER_OUTPUT_MB` is optional and defaults to a 64 MiB
IPC output cap; DEX string records travel with a shared provenance table. Missing or invalid required configuration fails closed. Limits apply
per parse operation and per isolated lazy read, not to the total analysis and not as
a native-code sandbox. With no configuration, parsing remains in-process and the
receipt explicitly says `not_enforced`; no default performance benefit is claimed.
Linux uses an address-space limit (RLIMIT_AS), not measured RSS; Windows uses a Job
Object whose enforcement must be verified on Windows rather than inferred from Linux
tests. If macOS cannot enforce the requested memory limit, parsing fails closed.

**Timeout scope:** If the initial `analyze` load fails with a parser receipt, the CLI writes
`*.parser-failure.json` instead of an empty report. In a report, `meta.parser_execution`
covers only that initial load. A later `reason=parser_timeout` in `meta.file_read_visibility`
records a gap for the analyzer requesting the isolated read. In `meta.analyzer_receipts`,
`execution=scheduler_timeout` means a task was unfinished at the parallel short-batch deadline.
An external caller timing out without an inner receipt does not establish a parser timeout.

## Pinned dependencies and reproduction

Parsing is owned by upstream libraries — a different androguard version may produce a different report. [`requirements.lock`](requirements.lock) pins the runtime dependencies:

```bash
python -m venv .venv-forensic
.venv-forensic/bin/pip install -r requirements.lock
.venv-forensic/bin/pip install --no-deps .
```

To reproduce an old report use the code, rules and dependency lock of that time (`meta.dependency_versions` can be checked), and preserve the sample hashes, parameters, external tools, caches and raw responses. Online data and device state change over time; pinned dependencies do not guarantee byte-identical output.

## Developing from source

```bash
git config core.hooksPath .githooks
```

The hook scans staged added lines and by default blocks suspected real IPs, credentials, case names, contact identifiers, secondary package names, and unjustified or bulk exemptions. An inline exception must be written as `leak-scan:` + `allow` + a per-line reason. For committed changes use `fxapk leak-scan --base origin/master --strict` to check the entire candidate diff. Prefer the reserved ranges for test data — `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `example.com`; when a reserved value cannot trigger the code path, use a mock or a justified synthetic fixture. A real address cannot be taken back once pushed.

Code behavior changes pass `python -m ruff check fxapk tests`, `python -m pyright fxapk` and `python -m pytest -q` locally (the `dev` extra includes `hypothesis` and `z3-solver` for deterministic property tests and Z3 formal invariant cross-checks).

The full development conventions and workflows (CI install modes, the fixed JADX regression, candidate submission, the release-evidence rehearsal and leak-scan details) are in [DEVELOPMENT.md](DEVELOPMENT.md) (Chinese).

## Compliance boundaries

For authorized security research and analysis only; no offensive or exploitation capability is provided. Passive by default: overseas servers get passive attribution only (RDAP / WHOIS / DNS / ASN / CT), sample business URLs are not actively fetched, but DNS queries may be observed. The few capabilities that send requests to a target are off by default and enabled only by explicit authorization flags; `capture-web` needs `--authorized` and performs bounded GETs only on targets inside the allowlist. Unpacking applies to the sample itself and runs on an authorized analysis machine.

## Pre-report materials

```bash
fxapk case source-catalog --category all                      # read-only source catalog; sends no queries
fxapk case provider-plan private/report.json --out private/provider-plan.json   # provider-role review queue
fxapk case package private/demo/pkg/report.json --case-id DEMO --producer analyst --out private/demo/pkg/case-package.json
fxapk case prepare-materials private/demo --out private/demo/pre-report.json
```

`review_required`, `partial` and `failed` are not confirmations of completion. The three capture rounds are filed separately; counts are not spliced across rounds. See [PRE-REPORT-WORKFLOW.md](PRE-REPORT-WORKFLOW.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

## Live Android screen preview

`auto`, `capture`, `analyze --dynamic` and `batch` enable `--mirror` during live Android analysis. The updated Android UI plugin also supports it for `ui run-plan`. Static analysis opens no window. Use `--no-mirror` to disable the viewer independently of `--no-android-ui`.

Get [scrcpy from the official repository](https://github.com/Genymobile/scrcpy) and keep its companion files together. Add its directory to PATH or set `tools.scrcpy` to an absolute path in [fxapk-tools.json](tools/TOOLCHAIN.en.md) (`scrcpy.exe` on Windows). fxapk supplies the same adb and device serial to the viewer. With multiple devices, `auto` and `batch` reuse their selected target. Use `capture --serial TEST_SERIAL` for standalone capture. Analysis continues if the target cannot be confirmed, the tool is missing or the viewer fails.

The window shows the **entire display**, including notifications and other apps. Scrcpy temporarily runs a server on the device via adb. Confirm permission to run it and show the display. The viewer disables input, audio and automatic wake-up, records no video and requests at most 1280 pixels on the long edge and 30 fps. Protected windows may appear black. Automated taps may have no visible touch marker.

All capture rounds within an `auto` run share one window. Closing it leaves analysis running and it stays closed through later rounds. Completion or cancellation cleans up only the viewer started for this run. Preview frames stay out of the evidence archive. Existing screenshot and report handling is unchanged.

## Optional Android UI plugin

`fxapk-android-ui` provides `ui capabilities` / `ui snapshot` / `ui run-plan`; device commands take an explicit `--serial`, and observations/plans also require `--package` and a new `--out`. `auto` and `capture` enable `--android-ui` by default (use `--no-android-ui` to disable), lazily discovering the plugin only during live device runs with zero offline cold-start overhead, and run bounded target-UID WebView CDP DOM collection into dual-plane sideload assessment. Screenshots, layouts and diagnostics may contain raw values. See [ANDROID-UI.en.md](ANDROID-UI.en.md).

## Flutter and Hermes setup

Default React Native bundle detection, newer HBC formats and Flutter string counts require **the core and the relevant plugin from the same current checkout**. Updating only a plugin or using an older release such as v2.5.1 is not enough. In a fresh Python 3.11+ virtual environment, run this from the repository root:

```bash
python -m pip install . ./plugins/fxapk-hermes ./plugins/fxapk-flutter
```

Pip may download dependencies. `analyze --offline` disables third-party attribution lookups; regular Android APK inputs may still start local ADB and check for devices, while non-Android (iOS / Windows) inputs perform zero `adb` probes. Static checks do not require a connected device.

## Optional Flutter AOT plugin

`fxapk-flutter` performs offline AOT static analysis on identified Flutter samples: full Blutter/Docker container disassembly is Android ARM64 APK only; in `--flutter auto` Docker-free fallback (`mode="aot_static_only"`), it covers Android ARM64 `libapp.so`, paired iOS `.ipa` `Payload/<App>.app/Frameworks/App.framework/App` (paired with `Flutter.framework/Flutter`, not unpacked `.app` directories), and Windows desktop portable `.zip` `<root>/data/app.so` (paired with `<root>/flutter_windows.dll`, `windows_isolate_heuristic_scan`) for bounded heuristic static URL and Chinese business phrase candidate extraction. `analyze` controls the stage via `--flutter auto` (default) / `off` / `required`, where `required` preserves the report but exits 4 on failure; `--flutter-toolchain` points to a local toolchain.json (falling back to `FXAPK_FLUTTER_TOOLCHAIN` or `~/.fxapk/flutter/toolchain.json`); `--flutter-timeout` accepts 1-1800 seconds (default 300) and bounds a single container run only - it is not a whole-pipeline deadline. The `auto` command has no Flutter options. A missing plugin or toolchain is recorded as a coverage gap; nothing is installed automatically. `analyze` also compares the parse-time snapshot with the final fingerprint: if the input file changed during analysis, it keeps the snapshot-bound report and exits 4 (this applies to `--flutter auto` as well).

```text
fxapk analyze sample.apk --offline --flutter auto --out analysis
fxapk analyze sample.apk --offline --flutter required --out analysis-required
fxapk flutter analyze sample.apk --out flutter-result
fxapk flutter query flutter-result --symbol UploadService.uploadContacts
fxapk flutter query flutter-result --text contacts
fxapk flutter attach flutter-result --report analysis/sample.json --out new-revision
```

`attach` requires the report `meta.sample_sha256` to equal the bundle's bound APK hash and writes to a new output directory; original report bytes are preserved as `source-report.json` and lead grading/closure are not recomputed. During `analyze`, static Flutter URL endpoints also emit deduplicated companion `domain`/`ip` endpoints (`derived-native`, non-direct), generating `review`-tier `DOMAIN`/`IP` leads in `report.leads` / `digest.leads` without triggering automatic online enrichment. Cache and manifest hashes prove byte equality, not content truth. Queries and evidence bundles are not redacted. Configuration, cache keys and supported scope: [plugins/fxapk-flutter/README.md](plugins/fxapk-flutter/README.md).

**String counts only:** `fxapk flutter unicode-coverage libapp.so` reads one file on a Windows fixed local volume, without Docker or Blutter. Only the [eight tested Dart 3.2.6–3.12.2 compressed-pointer snapshot layouts](plugins/fxapk-flutter/README.md#raw-unicode-coverage-index-5) are supported (Android ARM64). `partial` (exit 0) returns only status, reason and three counts: canonical isolate strings, UTF-16LE objects and objects containing basic Han characters. It prints no string values or offsets and does not measure business logic coverage. A single-file check that returns `unavailable` exits 1 with no counts. A missing or extra file argument exits 2.

## Cross-platform static analysis (iOS / Windows)

`fxapk analyze <path> --offline --out out` detects and dispatches non-Android inputs via single-descriptor magic inspection (pure-stdlib bounded static parsing, never executes samples, zero `adb` probes, rejects symlinks/reparse points; `--dynamic` and `--extra-dex` exit 2):

- **iOS:** `.ipa`, `.app` directories, Mach-O (including Fat universal binaries), and `.mobileprovision` / `.mobileconfig` profiles; emits `meta.ios_bundle` (including `main_executable` member, SHA-256, and size), certificates, URL schemes, associated domains, `IOS-PAYMENT-SCHEME-HIJACK`, content-admitted extensionless text, and cross-platform candidates.
- **Windows:** `.exe`/`.dll` (PE32/PE32+/.NET/Go/Rust/Electron ASAR/PyInstaller), unpacked directories, `.msi` (MS-CFB v3/v4, MSI tables, CAB `NONE`/`MSZIP`, `\x05DigitalSignature`), and portable `.zip` (including `.lnk`/`.url` shortcuts, companion non-system imported DLL sideloading inspection across directories/ZIP/MSI, and string extraction from the first two unsigned/differently signed companion DLLs); emits `meta.windows_pe`, findings such as `WIN-DLL-SIDELOADING-PAIR`, `WIN-MSI-CUSTOM-ACTION-SCRIPT`, `WIN-LNK-SUSPICIOUS-LAUNCH`, and `WIN-SCRIPT-PERSISTENCE` (with PowerShell `-EncodedCommand` decoding), SFX overlay gap `pe_installer_overlay_unextracted`, plus Authenticode `SIGNING` leads (PE runs local image-digest and leaf-key signature verification in `pe_static.authenticode_verification`, flagging grafted certificates as `unverified:image_digest_mismatch` without online CA-chain/revocation checks; outer MSI `\x05DigitalSignature` stays `cms_envelope_unverified`; verify with `Get-AuthenticodeSignature` or `osslsigncode` before formal escalation).
- Local `report.json`, HTML, CSV, and `letters` retain verbatim originals; default limited redaction applies strictly to `digest` (`--redact`) and read-only `fxapk-mcp`.

## Optional Hermes and local MCP plugins

`fxapk-hermes` is not published to PyPI. See [setup](#flutter-and-hermes-setup) and [supported HBC versions](plugins/fxapk-hermes/README.md).

- **One file:** `fxapk hermes inspect local.hbc`. An isolated `python -I` worker reads the string table without executing bytecode. `--timeout` defaults to 30 seconds (range 1–300).
- **One archive sample (APK / Split / IPA):** `fxapk analyze sample.apk --hermes auto --out rn-out`. Hermes defaults to `auto` (when `fxapk-hermes` is installed and HBC v84–v99 bytecode is detected in an Android APK, Split `.xapk`/`.apks` archive via `split_bundle.file_sources` (up to 4 splits holding Hermes bytecode are scanned; the rest are recorded as `split_hermes_members_not_scanned`) with `container_sha256` / `member_sha256` verification, or iOS `.ipa`, it runs offline in an isolated `python -I` subprocess; compatible with default `--online` without triggering automatic enrichment; pass `--hermes off` to disable; with `--dynamic`, the static stage and unpack reanalysis keep the same `--hermes` value (an explicit `off` is not re-enabled; the `fxapk auto` command has no such option and always uses `auto`); in `required` mode, a non-`ok` Hermes result preserves the report and exits 4).
- The check prioritizes `.hbc` members, then considers `assets/index.android.bundle` and `assets/**/*.bundle` in Android APKs or `.jsbundle` / `.bundle` files under `Payload/<App>.app/` in iOS `.ipa` archives only if the HBC header passes (plain JS is skipped). `meta.hermes_analysis` records inspection results, bytecode versions, and host-only candidates (`host_only=true`; `digest` projects counts and allowlisted coverage gaps only, never raw URLs or queries), while local `report.json` `endpoints` receive full `scheme://host:port/path?query` URLs (stripping `#fragment` only) plus companion `domain`/`ip` `derived-hermes` static candidates (`runtime_observed=false`), generating `review`-tier leads while staying strictly isolated from direct, runtime, auto-enrichment, or closure evidence.

- `fxapk-mcp`: local read-only MCP stdio server requiring `--corpus-root <corpus-dir>` at startup (e.g., `fxapk-mcp --corpus-root /path/to/corpus`). Exposes eight redacted read-only tools (`corpus_match`, `evidence_slice`, `blocked_claims`, `five_layer_attribution`, `provider_roles`, `evidenced_actionability`, `subpoena_receipts`, `decode_provenance`) with no network listener, no writes, strict allowlist projection (no raw targets, recipients, custody refs, paths, or keys/IVs/AAD/plaintext), and zero-write verified reuse of a pre-existing checkpointed derived SQLite index (`mode=ro&immutable=1`) after bounded JSONL+catalog validation, row-by-row digest authentication, and verifying no `-wal`/`-shm`/`-journal` sidecars (falling back transparently to authoritative JSONL otherwise). Pair with a matching core checkout for all eight tools (`provider_roles`, `evidenced_actionability`, and `subpoena_receipts` return `unavailable` on older cores lacking those APIs). Not published to PyPI; see [plugins/fxapk-mcp/README.md](plugins/fxapk-mcp/README.md).

## License

[MIT](LICENSE)

### Version provenance in new reports

New pipeline reports record version observations under `meta.tool_version_provenance`:
`effective_version` matches `meta.tool_version`; `selected_source` is `distribution`,
`source`, or `unknown` when the active result cannot be mapped; `source_version` is the
build declaration shipped with source and wheel, and `distribution_version` is installed
distribution metadata. Missing values are `null`, `distribution_status` distinguishes
`available` / `missing` / `invalid` / `error`, and `consistency` is `consistent` /
`conflict` / `unverifiable` (missing either source is never treated as consistent). On
conflict, a warning is logged once per report generation boundary pointing to this field
and `selfcheck`.

This records declaration consistency only; it does not prove unmodified source or a
trusted release build. `tool_version` still prefers distribution metadata, and corpus
identity/ingest rules are unchanged. Reading or exporting older reports never backfills
this field or migrates, rekeys, or rewrites historical evidence; its absence means it was
not recorded when that report was produced.
