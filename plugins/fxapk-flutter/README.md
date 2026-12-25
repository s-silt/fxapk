# fxapk-flutter

Offline Flutter AOT analysis with a prepared Blutter executable. Installed as an
optional `fxapk.plugins` distribution; core analysis remains usable without it.
It requires fxapk core 2.0.0 or later and is installed from a GitHub Release
attachment wheel or the editable source install below.
Full Blutter/Docker disassembly analyzes Android ARM64 `libapp.so`, using the
same APK's `libflutter.so` to identify Dart. Android APK `--flutter auto`
Docker-free fallback also requires the paired `libflutter.so` ELF in the APK,
whereas standalone `unicode-coverage` reads only a single supplied Android
ARM64 `libapp.so` file and does not require the APK or `libflutter.so`.
In `fxapk analyze --flutter auto` Docker-free fallback, the plugin also
supports bounded heuristic static candidate extraction on paired iOS `.ipa`
`Payload/<App>.app/Frameworks/App.framework/App` (paired with
`Flutter.framework/Flutter`, not unpacked `.app` directories) and on Windows
desktop portable `.zip` `<root>/data/app.so` (paired with
`<root>/flutter_windows.dll`). It does not execute the sample, contact its
servers, inject the generated Frida template, or claim full Dart source
recovery.

## Local installation and toolchain

```powershell
python -m pip install -e ./plugins/fxapk-flutter
fxapk flutter capabilities --apk sample.apk
```

Configuration comes from `--toolchain` / `--flutter-toolchain`, then
`FXAPK_FLUTTER_TOOLCHAIN`, then `~/.fxapk/flutter/toolchain.json`. Example structure:

```json
{
  "schema_version": "fxapk-flutter-toolchain/1",
  "docker": "docker",
  "cache_dir": "<absolute local cache directory>",
  "entries": [{
    "dart_version": "<exact Dart version>",
    "snapshot": "<32 hex snapshot identifier>",
    "abi": "android_arm64",
    "compressed_pointers": true,
    "snapshot_flags": ["<exact sorted flags from the snapshot>"],
    "binary": "<absolute path to prepared Linux Blutter executable>",
    "binary_sha256": "<executable SHA-256>",
    "image_id": "sha256:<prepared Docker image ID>",
    "blutter_revision": "<source revision used for this executable>"
  }]
}
```

Prepare dependencies separately. Match snapshot, ABI, version and all recorded
flags; record the Blutter revision, executable digest and Docker image ID. The
runtime image needs Python 3 and the executable's shared libraries. For the locally
accepted Dart 3.10.9 build this is Debian trixie with ICU and Capstone. Build on the
container's own filesystem, then export the executable. No analysis command pulls
images, fetches source, installs packages or automatically recompiles.

The backend mounts inputs and executable read-only, disables network and runs
without additional Linux capabilities, with 2 CPUs, 6 GiB memory, a 64-process
limit, per-file/aggregate artifact limits and a configurable timeout. Only the
uniquely named task container is removed. A per-cache lock enforces one analysis
at a time; a stale lock after abrupt host termination must be investigated before
manual removal. Do not remove a lock belonging to an active job.

## Usage

```text
fxapk analyze sample.apk --offline --flutter auto --out analysis
fxapk analyze sample.apk --offline --flutter required --out analysis-required
fxapk flutter analyze sample.apk --out flutter-result
fxapk flutter query flutter-result --symbol UploadService.uploadContacts
fxapk flutter query flutter-result --text contacts
fxapk flutter attach flutter-result --report analysis/sample.json --out new-revision
```

For Android ARM64 APKs, `auto` runs the prepared Blutter/Docker backend when a
toolchain is configured, and falls back to bounded Docker-free Dart AOT
canonical string extraction (`status="partial"`, `mode="aot_static_only"`,
`runtime_observed=false`) when no toolchain is configured. For paired iOS
`.ipa` archives (`Payload/<App>.app/Frameworks/App.framework/App` +
`Flutter.framework/Flutter`), `auto` runs bounded Docker-free Mach-O isolate
snapshot heuristic static extraction (`status="partial"`,
`mode="aot_static_only"`, outer `reason="toolchain_not_configured_aot_static_fallback"`,
nested `aot_static.reason="ios_isolate_heuristic_scan"`,
`runtime_observed=false`). For Windows desktop ZIP inputs with exactly one
`<root>/data/app.so` (ELF, x86-64 or AArch64) next to `<root>/flutter_windows.dll`,
`auto` runs the same bounded isolate-snapshot heuristic on `app.so`
(`aot_static.reason="windows_isolate_heuristic_scan"`, `basis="heuristic_static"`);
EXE, MSI and directory inputs are not scanned. Missing plugins, APK/IPA identity mismatches, or
incompatible explicit toolchains still record explicit coverage errors while
other analyzers continue. `off` skips deep analysis. `required` strictly
requires a full Blutter run (`status="ok"`) and returns a nonzero exit after
preserving the report if Flutter analysis did not succeed. `--flutter-timeout`
controls the per-analysis container deadline; standalone `analyze` uses
`--timeout`. `--no-cache` forces a fresh run.

Every standalone output directory must be new. The content cache keys include
both library digests, exact compatibility, toolchain identity, plugin and index
versions. Cache hits validate every artifact and rebind the result to the current
APK. Invalid cache entries are retained under an `invalid-*` name and recomputed.

## Evidence and limitations

The bundle contains exact library copies, Blutter assembly/object dumps, SQLite
function/call/string indexes, an execution receipt and a hashed file manifest.
Every direct ARM64 `BL` edge is checked against the original ELF instruction,
using ELF segment address translation; mismatches remain explicitly unverified.
Indirect/virtual calls are counted as coverage gaps. Function indexing includes
abstract classes, static methods and constructors. Symbol availability depends
on the input; zero matches never proves absence of behavior.

Queries return exact local strings and are not redacted. Routine command summaries
contain only counts and states. Keep bundles and query output in controlled local
case storage. Generated Frida scripts are retained as unexecuted artifacts.

URLs are only extracted as literal candidates, with function/instruction/source
references. No base/path concatenation or upload-destination claim is inferred
from adjacent strings. Framework URLs still pass through existing fxapk noise
and enrichment admission rules. `derived-native`, `runtime_observed=false` and
unknown reachability prevent these records from becoming actual transmission
proof. Build-path candidates are distinguished from Dart package namespaces and
dependency paths. The manifest's `ok` means the bounded tool/index run finished,
not that every function or business path was recovered.

`attach` requires an exact `meta.sample_sha256` match, writes a new report and
copies the bundle. Original report bytes are retained; existing report fields,
lead grades and closure remain unchanged. Older attachments remain at the explicit
`source_report.source_artifact_base`; package builders must include the new bundle
and resolve any prior attachment references when creating a self-contained package.
Hashes establish byte consistency, not artifact authenticity or actual App behavior.

Output and cache directories must be disjoint from each other and from the bundle; overlapping paths are rejected before any write. A missing or invalid toolchain configuration fails before the output directory is created, so no failure.json is produced in that case. Pipeline invocations bind the parser's APK snapshot hash before and after the backend run.

### Raw Unicode coverage (index 5)

On **Windows fixed local volumes only**, inspect a single local library
without Docker, Blutter or a toolchain file:

```text
fxapk flutter unicode-coverage libapp.so
```

This explicit command reads one pinned regular file (up to 128 MiB). It
prints only JSON status, reason and, on partial success (exit 0), the three
counts below. It creates no index, cache or report and never changes
`analyze`, `auto` or `required` behavior. Unsupported platforms
(`unsupported_platform`), older cores without the pinned reader
(`unsupported_core`), unsafe inputs and parser gaps return `unavailable`
(exit 1), never a less restrictive read. No strings or offsets are emitted.

`coverage.aot_unicode` counts canonical isolate strings, TwoByteString objects,
and objects containing U+4E00–U+9FFF. Offsets are file-relative; `fill_end` is
exclusive. Success is **partial**: framework constants may be present, and this
is not source attribution, a string dump, a classifier input or a measure of
business coverage. The VM pool, noncanonical strings and arbitrary rodata are
not searched. Unknown layouts, budget exhaustion and invalid text return
`unavailable` with a reason and **no counts**.

Only the eight empirically verified compressed-pointer Android ARM64 product
Dart AOT snapshots (Dart 3.2.6, 3.5.3, 3.6.0, 3.9.2, 3.10.9, 3.11.4, 3.12.0,
3.12.2) are admitted; unverified snapshot hashes, non-ARM64 ELFs, corrupted
clusters, and unpaired UTF-16 surrogates fail closed as `unavailable`.
The reader bounds the stream to 16 MiB, 524288 objects, 4096 clusters, 131072
canonical strings and 4096 UTF-16 units per decoded string. It walks verified
allocation records and cross-checks **every** first-cluster fill length before
decoding. Uncompressed snapshots use a different representation.
In Docker-free `auto` fallback mode (`extract_aot_static_candidates`), verified
`OneByteString` and `TwoByteString` entries yield bounded static URL candidates
(`<= 256`, tagged `derived-native`, `runtime_observed=false`, `reachability=unknown`,
excluding Dart/Flutter/W3C/ICU SDK boilerplate) and bounded readable Chinese
business phrases (`<= 128`, gated by whole-object character legality,
GB2312/Big5 Level-1 density, and ICU/MaterialLocalizations boilerplate
filtering). Raw `business_terms` are never projected into compact digests. For paired iOS
`.ipa` inputs in `auto` fallback (`extract_ios_macho_aot_candidates`), the
plugin scans the Mach-O isolate snapshot with bounded parity-locked UTF-16LE
and ASCII heuristics (`aot_static.reason="ios_isolate_heuristic_scan"` and
`aot_unicode.reason="ios_isolate_heuristic_scan"`, outer
`reason="toolchain_not_configured_aot_static_fallback"`,
`canonical_strings=0`, `runtime_observed=false`), emitting URL and Chinese
business phrase candidates subject to the same budgets and digest exclusions;
paired Windows desktop `.zip` inputs (`<root>/data/app.so` +
`<root>/flutter_windows.dll`) follow the same bounded isolate-snapshot
heuristic path (`aot_static.reason="windows_isolate_heuristic_scan"`,
`basis="heuristic_static"`).
See Dart 3.10.9 [snapshot boundaries](https://github.com/dart-lang/sdk/blob/3.10.9/runtime/vm/snapshot.h),
[cluster order and StringSerializationCluster](https://github.com/dart-lang/sdk/blob/3.10.9/runtime/vm/app_snapshot.cc)
and [integer encoding](https://github.com/dart-lang/sdk/blob/3.10.9/runtime/vm/datastream.h).

Compiler check: Dart 3.10.9 AOT kernel, Flutter 3.38.10 Android ARM64 release
`gen_snapshot --snapshot_kind=app-aot-elf --strip --print_cluster_information`.
A constant list indexed by argument count used two Chinese labels (one with
a supplementary emoji) and plain text. Both file ranges matched the known
labels. Replacing the labels with ASCII or just emoji gave 0 Han objects;
the ASCII build still had one wide object. Compare offsets against the
**isolate** Alloc/Fill String log, not the first (VM) log. No ELF was executed.

Reproduce offline with the [Dart 3.10.9 Windows x64 SDK](https://dart.dev/get-dart/archive)
and the Windows x64 Android ARM64 release `gen_snapshot.exe` for the
[Flutter 3.38.10 engine revision](https://github.com/flutter/flutter/blob/3.38.10/bin/internal/engine.version).
In an empty directory with these tools prepared locally, save as `inert.dart`:

```dart
void main(List<String> argv) {
  const texts = ['山水游记', '🌙星空', 'plain text'];
  print(texts[argv.length % texts.length]);
}
```

```powershell
.\dart-sdk\bin\dartaotruntime.exe .\dart-sdk\bin\snapshots\gen_kernel_aot.dart.snapshot --platform=dart-sdk/lib/_internal/vm_platform_strong.dill --aot --tfa -o inert.dill inert.dart
.\gen_snapshot.exe --snapshot_kind=app-aot-elf --elf=inert.so --print_cluster_information --strip inert.dill 2> clusters.txt
python -c "from pathlib import Path; from fxapk_flutter.aot_unicode import unicode_coverage; print(unicode_coverage(Path('inert.so').read_bytes()))"
```

With the plugin importable, expect wide/basic-Han counts 3/2. Replace the
first two labels with `river` and `forest` (1/0), then 🌙 and 🌍 (3/0).
Add the ELF file offset of `_kDartIsolateSnapshotData` to the isolate's first
`Fill String` offset for comparison. No changes to URL indexing or scoring.

Upstream: https://github.com/worawit/blutter (MIT). This plugin is an adapter; the
upstream executable and Dart sources are kept in the local toolchain, not vendored
with case material into fxapk. First locally accepted combination: Android ARM64,
Dart 3.10.9 with the tested snapshot/flags. Other combinations require a separate
prepared entry and real-sample acceptance.
