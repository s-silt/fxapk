"""Build and verify an unsigned benign parser fixture with caller-supplied local tools."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import zlib
from importlib import import_module
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger

_ROOT = Path(__file__).resolve().parent
_HBC_READERS = _ROOT.parents[2] / "plugins/fxapk-hermes/src"
_MAX_MEMBER = 1024 * 1024


def _exe(folder: Path, name: str) -> Path:
    return folder / (name + ".exe" if os.name == "nt" else name)


def _bounded(path: Path) -> bytes:
    with path.open("rb") as stream:
        content = stream.read(_MAX_MEMBER + 1)
    if len(content) > _MAX_MEMBER:
        raise ValueError("fixture member exceeded 1 MiB")
    return content


def _check_dex(body: bytes) -> None:
    if len(body) < 112 or body[:8] != b"dex\n035\x00":
        raise ValueError("expected DEX 035")
    if hashlib.sha1(body[32:], usedforsecurity=False).digest() != body[12:32]:
        raise ValueError("DEX signature mismatch")
    if zlib.adler32(body[12:]) != struct.unpack_from("<I", body, 8)[0]:
        raise ValueError("DEX checksum mismatch")
    if "toy_fixture_literal" not in DEX(body).get_strings():
        raise ValueError("compiled DEX marker missing")


def _check_elf(body: bytes) -> None:
    if (len(body) < 64 or body[:6] != b"\x7fELF\x02\x01"
            or struct.unpack_from("<HH", body, 16) != (3, 183)
            or b"toy_fixture_native" not in body):
        raise ValueError("expected ARM64 ELF shared object and fixture marker")


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--jdk", type=Path, required=True)
    cli.add_argument("--build-tools", type=Path, required=True)
    cli.add_argument("--hermesc", type=Path, required=True)
    cli.add_argument("--clang", type=Path)
    cli.add_argument("--out", type=Path, required=True, help="new output directory")
    args = cli.parse_args()
    out = args.out.resolve()
    out.mkdir(exist_ok=False)
    jdk = args.jdk.resolve(strict=True) / "bin"
    sdk = args.build_tools.resolve(strict=True)
    child_env = dict(os.environ, TEMP=str(out), TMP=str(out), TMPDIR=str(out))

    # Explicit compiler paths; no package managers, downloads, fixture execution or shell.
    def run(exe: Path, *argv: Path | str) -> None:
        subprocess.run(
            [str(exe.resolve(strict=True)), *map(str, argv)],
            check=True, cwd=out, env=child_env, timeout=60,
        )

    run(_exe(jdk, "javac"), "--release", "8", "-g:none", "-d", out, _ROOT / "Fixture.java")
    run(_exe(jdk, "java"), f"-Djava.io.tmpdir={out}", "-cp", sdk / "lib/d8.jar",
        "com.android.tools.r8.D8", "--min-api", "21", "--output", out,
        out / "org/example/fixture/Fixture.class")
    run(_exe(sdk, "aapt2"), "link", "--manifest", _ROOT / "AndroidManifest.xml", "-o", out / "base.apk")
    run(args.hermesc, "-emit-binary", "-out", out / "fixture.hbc", _ROOT / "fixture.js")

    target = out / "toy_multi_container.apk"
    hbc = _bounded(out / "fixture.hbc")
    dex = _bounded(out / "classes.dex")
    contents = {"classes.dex": dex, "assets/fixture.hbc": hbc}
    with ZipFile(out / "base.apk") as base:
        names = base.namelist()
        if len(names) != len(set(names)) or set(names) not in (
                {"AndroidManifest.xml"}, {"AndroidManifest.xml", "resources.arsc"}):
            raise ValueError("unexpected AAPT2 base archive")
        for name in names:
            item = base.getinfo(name)
            with base.open(item) as stream:
                data = stream.read(_MAX_MEMBER + 1)
            if item.file_size != len(data) or len(data) > _MAX_MEMBER:
                raise ValueError("unexpected AAPT2 member size")
            contents[name] = data
    if args.clang is not None:
        obj = out / "libtoy_fixture.so"
        run(args.clang, "--target=aarch64-linux-android21", "-fuse-ld=lld", "-nostdlib", "-shared",
            "-Wl,--build-id=none", "-Wl,-soname,libtoy_fixture.so", "-o", obj, _ROOT / "fixture.c")
        native = _bounded(obj)
        _check_elf(native)
        contents["lib/arm64-v8a/libtoy_fixture.so"] = native

    sys.path.insert(0, str(_HBC_READERS))
    extract_strings = import_module("fxapk_hermes.hbc").extract_strings

    logger.disable("androguard")
    _check_dex(dex)
    if "toy_fixture_hermes" not in extract_strings(hbc):
        raise ValueError("compiled HBC marker missing")
    with ZipFile(target, "x") as archive:
        for name, data in sorted(contents.items()):
            item = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            item.compress_type = ZIP_STORED
            archive.writestr(item, data)
    with ZipFile(target) as archive:
        if archive.namelist() != sorted(contents) or archive.testzip() is not None:
            raise ValueError("fixture ZIP verification failed")
        if any(archive.read(name) != data for name, data in contents.items()):
            raise ValueError("fixture ZIP member mismatch")
    apk = APK(str(target), skip_analysis=False)
    if not apk.is_valid_APK() or apk.get_package() != "org.example.fixture":
        raise ValueError("binary Manifest identity check failed")
    with target.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    print(json.dumps({"members": len(contents), "sha256": digest,
                      "native_elf_validated": args.clang is not None}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
