"""Build a separate Windows x64 Unicorn runtime from the official 2.1.4 sdist.

Uses Visual Studio 2022 and CMake. Optional installation adds a separate copy
to the active Windows virtual environment. Never replaces or downloads files.
Only the Windows translation cache allocator changes. All guest architectures
and upstream guest execution limits are retained. This script ships no Unicorn
binary. Anyone redistributing a build must comply with the upstream licenses.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# https://pypi.org/project/unicorn/2.1.4/#files
SOURCE_SHA256 = "00567a70e323f749b419cd86bee4f9115beab7ebba32194581c090cbb7c59cff"

# Replace the Windows-only demand allocator in an isolated, verified tree.
# No vector exception handler is needed for an already committed buffer.
_WINDOWS_ALLOCATOR = r"""
#elif defined(_WIN32)
static size_t fxapk_committed_bytes(void *start, size_t requested)
{
    size_t seen = 0;
    MEMORY_BASIC_INFORMATION region;
    while (seen < requested) {
        if (!VirtualQuery((unsigned char *)start + seen, &region, sizeof(region))
            || region.AllocationBase != start || region.State != MEM_COMMIT
            || region.RegionSize == 0) {
            return 0;
        }
        seen += region.RegionSize;
    }
    return requested;
}

static inline void *alloc_code_gen_buffer(struct uc_struct *uc)
{
    size_t bytes = uc->tcg_ctx->code_gen_buffer_size;
    void *base = VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_COMMIT,
                              PAGE_EXECUTE_READWRITE);
    if (base && fxapk_committed_bytes(base, bytes) != bytes) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

void free_code_gen_buffer(struct uc_struct *uc)
{
    void *base = uc->tcg_ctx->initial_buffer;
    if (base) {
        VirtualFree(base, 0, MEM_RELEASE);
    }
}

#if defined(TARGET_AARCH64) && !defined(TARGET_WORDS_BIGENDIAN)
__declspec(dllexport) size_t fxapk_unicorn_precommit_v1(struct uc_struct *uc)
{
    if (!uc || !uc->tcg_ctx || !uc->tcg_ctx->initial_buffer) {
        return 0;
    }
    return fxapk_committed_bytes(uc->tcg_ctx->initial_buffer,
                                 uc->tcg_ctx->initial_buffer_size);
}
#endif
"""


def _prepare(archive: Path, root: Path) -> Path:
    if archive.stat().st_size != 2900334:
        raise ValueError("Unexpected Unicorn 2.1.4 source size")
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        raise ValueError("Unicorn 2.1.4 source SHA-256 mismatch")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source:
        for member in source:
            if not member.name.startswith("unicorn-2.1.4/src/") or member.isdir():
                continue
            target = root / member.name
            if not member.isfile() or not target.resolve().is_relative_to(root):
                raise ValueError("Unsafe Unicorn source entry")
            target.parent.mkdir(exist_ok=True, parents=True)
            stream = source.extractfile(member)
            if stream is None:
                raise ValueError("Missing Unicorn source entry")
            with stream, target.open("xb") as output:
                shutil.copyfileobj(stream, output)

    tree = root / "unicorn-2.1.4" / "src"
    path = tree / "qemu" / "accel" / "tcg" / "translate-all.c"
    text = path.read_text(encoding="utf-8")
    start = text.index("\n#elif defined(_WIN32)\n#define COMMIT_COUNT")
    end = text.index("\n#else\nvoid free_code_gen_buffer(", start)
    path.write_text(text[:start] + _WINDOWS_ALLOCATOR + text[end:], encoding="utf-8", newline="\n")
    return tree


def build(archive: Path, output: Path, cmake: Path, jobs: int) -> tuple[Path, str]:
    if sys.platform != "win32" or not 1 <= jobs <= 32:
        raise ValueError("A Windows host and 1–32 build jobs are required")
    if not cmake.is_absolute() or not cmake.is_file():
        raise ValueError("Provide the absolute path to the trusted cmake.exe")
    if os.path.lexists(output):
        raise FileExistsError("Select a new runtime directory")
    parent = output.parent.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="uc-build-", dir=parent) as stage:
        root = Path(stage)
        source = _prepare(archive, root)
        build_dir = root / "build"
        subprocess.run(
            [str(cmake), "-S", str(source), "-B", str(build_dir), "-G", "Visual Studio 17 2022",
             "-A", "x64", "-DBUILD_SHARED_LIBS=ON", "-DUNICORN_INSTALL=OFF"],
            cwd=root, check=True,
        )
        subprocess.run(
            [str(cmake), "--build", str(build_dir), "--config", "Release", "--target", "unicorn",
             "--parallel", str(jobs)],
            cwd=root, check=True,
        )
        built = build_dir / "Release" / "unicorn.dll"
        digest = hashlib.sha256(built.read_bytes()).hexdigest()
        output.mkdir()
        library = output / "unicorn.dll"
        with built.open("rb") as src, library.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        if hashlib.sha256(library.read_bytes()).hexdigest() != digest:
            raise ValueError("Published Unicorn DLL differs from build output")
        return library.resolve(), digest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source", type=Path, help="Official unicorn-2.1.4.tar.gz")
    mode.add_argument("--install-dll", type=Path, help="Install a previously built, pinned DLL")
    parser.add_argument("--sha256", help="Required SHA-256 for --install-dll")
    parser.add_argument("--install", action="store_true", help="Register a new source build in this venv")
    parser.add_argument("--output", type=Path, help="New dedicated DLL directory")
    parser.add_argument("--cmake", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    if args.install_dll:
        if not args.sha256 or args.install or args.output or args.cmake:
            parser.error("--install-dll requires --sha256 without source build options")
        library, digest = args.install_dll, args.sha256
    else:
        if not args.output or not args.cmake or args.sha256:
            parser.error("--source requires --output and --cmake, without --sha256")
        library, digest = build(args.source, args.output, args.cmake, args.jobs)
    if args.install or args.install_dll:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from fxapk.core.unicorn_runtime import install_venv_runtime

        installed = install_venv_runtime(library, digest)
        print(f"Installed in this virtual environment at {installed}")
        print(f"SHA-256 {digest}")
        return
    print(f"FXAPK_UNICORN_DLL={library}")
    print(f"FXAPK_UNICORN_SHA256={digest}")


if __name__ == "__main__":
    main()
