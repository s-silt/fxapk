"""Build the repository's inert ARM64 fixture twice with a stock Linux CPU toolchain.

This optional developer tool never installs anything or loads or executes its output.
Run from the checkout: python tools/train_a_fixture_factory.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

SOURCE = b'const char toy_fixture_label[] = "toy_fixture_native";\nint toy_fixture_answer(void) { return 42; }\n'
FIXTURE_BLOB = "c2827bf800d1744f9577d091c615791be8ed6b50"
LIMIT = 1 << 20
SYSTEM_PATH = "/usr/bin:/bin"


def inspect_elf(data: bytes) -> str:
    """Validate the properties expected specifically of our compiled toy."""
    if not 64 <= len(data) <= LIMIT or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("invalid toy ELF header or length")
    if struct.unpack_from("<HHI", data, 16) != (3, 183, 1):
        raise ValueError("expected AArch64 ELF64 ET_DYN")
    if b"toy_fixture_native\0" not in data[64:]:
        raise ValueError("missing inert fixture marker")
    return hashlib.sha256(data).hexdigest()


def build() -> dict[str, object]:
    if hashlib.sha1(f"blob {len(SOURCE)}\0".encode() + SOURCE, usedforsecurity=False).hexdigest() != FIXTURE_BLOB:
        raise ValueError("fixture source differs from reviewed blob")
    compiler = shutil.which("clang", path=SYSTEM_PATH)
    linker = shutil.which("ld.lld", path=SYSTEM_PATH)
    if sys.platform != "linux" or not compiler or not linker:
        return {"status": "unavailable", "scope": "toy_elf_only"}
    with tempfile.TemporaryDirectory(prefix="fxapk-toy-") as directory:
        root = Path(directory)
        env = {"PATH": SYSTEM_PATH, "HOME": directory, "TMPDIR": directory,
               "LC_ALL": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": "315532800"}
        artifacts = []
        for run in ("one", "two"):
            work = root / run
            work.mkdir()
            (work / "fixture.c").write_bytes(SOURCE)
            subprocess.run([compiler, "--no-default-config", "--target=aarch64-linux-android21",
                            f"--ld-path={linker}", "-fuse-ld=lld", "-shared", "-nostdlib",
                            "-Wl,--build-id=none", "-Wl,-soname,libtoy_fixture.so",
                            "-o", "libtoy_fixture.so", "fixture.c"],
                           env=env, cwd=work, stdin=subprocess.DEVNULL,
                           timeout=45, check=True)
            with (work / "libtoy_fixture.so").open("rb") as stream:
                data = stream.read(LIMIT + 1)
            digest = inspect_elf(data)
            artifacts.append((data, digest))
        if artifacts[0] != artifacts[1]:
            raise ValueError("toy ELF differed between builds")
        return {"status": "pass", "scope": "toy_elf_only", "builds": 2,
                "sha256": artifacts[0][1], "bytes": len(artifacts[0][0]),
                "fixture_git_blob": FIXTURE_BLOB}


def main() -> int:
    result = build()
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())