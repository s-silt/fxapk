# Reproducible analysis tools

Run fxapk and install its Python tools with the same interpreter:

```powershell
.venv\Scripts\python.exe -m pip install -r tools/toolchain-requirements.txt
.venv\Scripts\python.exe -m pip check
.venv\Scripts\fxapk.exe doctor --no-fix --serial <your-test-device>
```

Install [mitmproxy 12.3.2](https://pypi.org/project/mitmproxy/12.3.2/) in a separate
Python 3.12+ environment and explicitly map its `mitmdump`, `mitmproxy` and `mitmweb`
scripts. The forensic lock and the proxy use different cryptography versions. Keep
the core dependencies intact and run `python -m pip check` in both environments.
Core static analysis retains the project's declared Python support.

In source mode, selecting a virtual environment's `mitmdump` also selects its adjacent
Python interpreter for reading saved sessions. Use only trusted tool environments.
Check `capture_signals.mitm_reader` for a missing interpreter. An invalid selection
blocks PATH fallback. The reader allows 60 seconds and 64 MiB of output. It transfers
up to 1 MiB per raw request or response body. Existing decoding and report limits
still apply. On truncation or read failure, the receipt records gaps and preserves
complete records. Without a selected virtual environment the in-process reader
remains available. Use `mitmdump -n -r synthetic.mitm -w exported.mitm` to check an
offline export without a listener.

Install review dependencies with the same interpreter using `python -m pip install "fxapk[review]"` (or `-e ".[review]"` in the source tree): pyelftools, Capstone 5, cryptography and Unicorn 2. This extra excludes fxfetch, JADX, adb and Frida. `intake-fetch --fxfetch <absolute-path>` selects a compatible independent CLI; `--fxapk` pins the analyzer. DEX/JADX validation uses the JADX mapping below. `recover-runtime` requires adb/root for `proc_mem` and compatible Frida for `frida`; it never deploys or starts those tools. Check per-task dependency receipts; `selfcheck` does not certify all offline-review tasks. See [the recovery pipeline](../RECOVERY-PIPELINE.md). Memory-bounded stages are unsupported on macOS. Linux JVM startup must fit the address-space budget or remains a JADX gap. Defaults bind the analyzer to the current interpreter, offline children disable adb probes, and recovery requires an existing adb server.

```powershell
py -3.12 -m venv .venv/toolchain/mitmproxy-env
.venv/toolchain/mitmproxy-env/Scripts/python.exe -m pip install mitmproxy==12.3.2
.venv/toolchain/mitmproxy-env/Scripts/python.exe -m pip check
```

The example uses the Windows Python launcher to select Python 3.12 explicitly.
If it is unavailable, use the absolute path to an installed Python 3.12+ interpreter;
do not create this environment with a Python 3.11 project interpreter.

For Frida and mitmproxy console scripts, resolution prefers the current interpreter's
scripts directory, then falls back to PATH. The fallback can still select a different
installation; use explicit mappings when a fixed executable is required.
Frozen application dispatch is unchanged.

For independently installed native tools, create `fxapk-tools.json` under
`sys.prefix` (normally `.venv/fxapk-tools.json`). Its format is:

```json
{
  "schema": 1,
  "tools": {
    "jadx": "C:/analysis-tools/jadx/bin/jadx.bat",
    "apktool": "C:/analysis-tools/apktool/apktool.bat",
    "adb": "C:/analysis-tools/platform-tools/adb.exe",
    "tshark": "C:/analysis-tools/wireshark/tshark.exe",
    "mitmdump": "C:/analysis-tools/mitmproxy-env/Scripts/mitmdump.exe",
    "mitmproxy": "C:/analysis-tools/mitmproxy-env/Scripts/mitmproxy.exe",
    "mitmweb": "C:/analysis-tools/mitmproxy-env/Scripts/mitmweb.exe"
  }
}
```

Use your own absolute executable paths. `FXAPK_TOOLCHAIN_FILE` selects an alternate
configuration file. An explicitly selected but missing executable, invalid JSON,
or unsupported schema fails closed and logs a warning instead of silently falling
back to a different tool version. Unlisted tools retain their normal discovery.
JADX's existing addon fallback remains available when no explicit selection exists.
The optional configuration is local machine data; do not commit it or ship it as
another computer's configuration. No permanent PATH changes are required.
`fxapk-tools.json` is trusted local execution configuration whose paths are maintained
by the local administrator; Windows `.bat` tools involve a command-interpreter execution chain.
For manual PowerShell use, `. ./tools/Use-Toolchain.ps1` selects these same tools
in the current session. It checks all configured analysis tools before changing
the session PATH. Running the project Python directly already uses the selection
inside fxapk; dot-sourcing is only needed for bare commands such as `jadx`.
Unlike fxapk's own resolution, the session script requires every listed tool to be
ready and does not support the JADX addon fallback.

The offline baselines are Wireshark/TShark 4.6.11 (see the official Wireshark release notes)
and [JADX 1.5.7](https://github.com/skylot/jadx/releases). Verify publisher
signatures or checksums and record paths and SHA-256 hashes locally. The existing
targets for Apktool 3.0.3 and Android Platform-Tools 37.0.1 remain unchanged.
Apktool is a manual aid. Repackaging uses ZIP replacement and SDK signing tools.

Synthetic captures were compared against TShark 4.6.8 and 4.6.9. Version 5.x is
outside this comparison. Each cleartext HTTP input gets a `capture_signals.tshark_http`
entry with exit codes, request counts and gaps. Times come from `frame.time_epoch`.
Missing fields or nonzero exits retain usable results. Empty input, missing tools
and failures are distinguishable.

The 1.5.6 and 1.5.7 CLI comparison used [Temurin 21](https://github.com/adoptium/temurin21-binaries/releases) for both the external
Java runtime and the compiler. Verify `java -version` and `javac -version` separately.
Set `JAVA_HOME` to the full JDK to run `JadxMethodReview.java`. CLI updates leave
system Java unchanged. Different CLI versions use distinct index keys. An unreadable
DEX entry keeps extracted findings with partial coverage and disables indexing for
that run, even with exit code 0. Timeouts, nonzero exits and truncated sources cannot
reuse or replace a complete index. Synthetic fixtures do not establish device compatibility.

The forensic lock and Flutter plugin both pin pyelftools 0.33. Pair the previous
lock and plugin to reproduce 0.32. Core commands still install separately. ELF
review covers static data only. Retain input and receipt hashes and compare bit
width, byte order, segments, file offsets, virtual addresses and limitations.
Check truncation, damage, budget exhaustion and missing dependencies separately.

Androguard stays at `>=4.1,<5`, locked to 4.1.4. For the next major version,
use identical APKs and record both environments and input hashes. Blank cells
mean untested. Explain additions, losses and changed locations.

| Area | What to compare | 4.1.4 | Candidate | Difference and retest |
|---|---|---|---|---|
| Manifest | Package, permissions, components, exported flags | | | |
| AXML | Namespaces, attributes, parse failures, resource references | | | |
| DEX | Class and method signatures per DEX, ordinal, failed shards | | | |
| Strings | Raw text, encoding, repeated locations and source DEX | | | |

Keep Capstone 5.0.9 and Unicorn 2.1.4 pinned. Verify decoding and isolated
execution separately from parser compatibility.

The optional `jadx` extra uses the lock's tree-sitter 0.27.0 and tree-sitter-java
0.23.5 for Java AST checks. Compare bindings 0.25.2, 0.26.0, 0.26.1 and 0.27.0.
Regex remains the default. Check `structure_backend` and `structure_backend_reason`
for the selected parser and any global or per-file fallback.

Device candidates are Platform-Tools 37.0.3, scrcpy 5.2, and a separate environment
with Frida 17.32.3, frida-tools 14.13.2 and frida-dexdump 2.0.1. Host checks leave
`toolchain-requirements.txt` unchanged. Select adb explicitly to avoid using a
copy bundled with scrcpy. Follow the [device checklist](../DEVICE-ACCEPTANCE.md)
before adopting a new combination.

Match the device's frida-server to the host Frida version, confirm root, and test
enumeration, native attach and Java bridge operation on an authorized test device.
Do not upgrade another device or replace its system tcpdump as an installation
side effect. A host version check alone is not a dynamic stability test.

For upgrade validation, run the relevant unit tests, lint/type checks and full
test suite, then exercise a synthetic APK and a controlled local HTTP exchange.
Record any skipped integration checks. Preserve existing evidence and indexes;
tool upgrades do not retroactively revalidate old results.
