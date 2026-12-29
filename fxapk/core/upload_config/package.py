"""Snapshot-only ZIP intake; never extract archive paths to the host."""

from __future__ import annotations

import io
import json
import re
import stat
import sys
import zipfile
from pathlib import Path

from fxapk.core.macho_static import load_plist_safely, parse_macho

from . import android, resource_scan, resources
from .model import Gap, MAX_MEMBER, MAX_READ, Row, sha, gap


def bounded(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise Gap("input_not_regular")
    with path.open("rb") as f:
        size = path.stat().st_size
        if not 0 < size <= limit:
            raise Gap("input_size_limit")
        raw = f.read(size + 1)
        if len(raw) != size:
            raise Gap("input_size_changed")
        return raw


class Package:
    def __init__(self, raw: bytes, platform: str):
        self.z = zipfile.ZipFile(io.BytesIO(raw))
        self.entries: dict[str, zipfile.ZipInfo] = {}
        self.remaining = MAX_READ
        if len(self.z.infolist()) > 30000:
            raise Gap("member_count_limit")
        for e in self.z.infolist():
            name = e.filename
            if e.is_dir():
                continue
            if (
                name in self.entries
                or e.orig_filename != name
                or len(name) > 512
                or "\\" in name
                or ":" in name
                or any(part in ("", ".", "..") for part in name.split("/"))
                or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in name)
                or stat.S_ISLNK(e.external_attr >> 16)
            ):
                raise Gap("ambiguous_or_unsafe_member")
            self.entries[name] = e
        self.root = ""
        if platform == "ios":
            apps = [s for s in self.entries if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", s)]
            if len(apps) != 1:
                raise Gap("ambiguous_ipa_root")
            self.root = apps[0].rsplit("/", 1)[0] + "/"
        elif platform != "android" or "AndroidManifest.xml" not in self.entries:
            raise Gap("unsupported_package")

    def read(self, name: str, limit: int = MAX_MEMBER) -> bytes:
        e = self.entries.get(name)
        if (
            e is None
            or e.flag_bits & 1
            or e.compress_type not in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)
        ):
            raise Gap("member_unreadable")
        if e.file_size > limit or e.file_size > self.remaining:
            raise Gap("member_or_total_limit")
        self.remaining -= e.file_size
        with self.z.open(e) as stream:
            raw = stream.read(e.file_size + 1)
        if len(raw) != e.file_size:
            raise Gap("size_mismatch")
        return raw

    def inventory(self) -> dict[str, str]:
        if sum(i.file_size for i in self.entries.values()) > MAX_READ:
            raise Gap("comparison_budget")
        self.remaining = MAX_READ
        return {name: sha(self.read(name, 128 << 20)) for name in self.entries}

    def large_image(self, result: Row, e: zipfile.ZipInfo) -> bool:
        if (
            e.file_size > resource_scan.MAX_IMAGE
            or len(result.get("large_images", [])) >= resource_scan.MAX_IMAGES
            or e.flag_bits & 1
            or e.compress_type not in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)
            or self.remaining < e.file_size + 4
        ):
            return False
        with self.z.open(e) as stream:
            head = stream.read(4)
        self.remaining -= len(head)
        if not resource_scan.is_image(head):
            return False
        data = self.read(e.filename, resource_scan.MAX_IMAGE)
        resource_scan.scan_image(result, e.filename, data)
        return True


def compare(package: Package, peer: Path, platform: str) -> Row:
    raw = bounded(peer, 512 << 20)
    other = Package(raw, platform)
    first = package.inventory()
    second = other.inventory()
    both = first.keys() & second.keys()
    diff = sorted(k for k in both if first[k] != second[k])
    return {
        "peer_sha256": sha(raw),
        "equal_members": len(both) - len(diff),
        "changed_count": len(diff),
        "changed": [{"member": k, "sha256": first[k], "peer_sha256": second[k]} for k in diff[:32]],
        "only_input": len(first) - len(both),
        "only_peer": len(second) - len(both),
        "list_truncated": len(diff) > 32,
        "comparison": "uncompressed_member_sha256",
    }


def _ios(result: Row, pkg: Package, media: dict[str, bytes]) -> None:
    from .ios import inspect_dylib

    root = pkg.root
    info, reason = load_plist_safely(pkg.read(root + "Info.plist", 1 << 20), max_bytes=1 << 20)
    if reason or not isinstance(info, dict):
        raise Gap("bad_info_plist")
    exe = info.get("CFBundleExecutable")
    bundle = info.get("CFBundleIdentifier")
    if not isinstance(exe, str) or "/" in exe or not isinstance(bundle, str):
        raise Gap("missing_ipa_identity")
    executable = pkg.read(root + exe, 128 << 20)
    main = parse_macho(executable, extract_strings=False)
    if not main.ok or main.errors:
        raise Gap("main_image_unavailable")
    result["main_sha256"] = sha(executable)
    result["main_encrypted"] = main.is_encrypted
    links = {
        dep.replace("@executable_path/", "")
        .replace("@loader_path/", "")
        .replace("@rpath/", "Frameworks/")
        for dep in main.dylibs
    }
    count = 0
    for name in sorted(pkg.entries):
        if not name.startswith(root) or not name.endswith(".dylib"):
            continue
        if name[len(root) :] not in links:
            continue
        try:
            raw = pkg.read(name, 16 << 20)
        except Gap as exc:
            gap(result, str(exc))
            continue
        if not re.search(
            rb"(?i)(?:_upl(?:oad)?_|_upload|_send_|_post_|_submit_|_report_|_collect_|_up_|_mnemonic|_private_key)",
            raw,
        ):
            continue
        if count >= 4:
            gap(result, "library_count_limit")
            break
        count += 1
        if main.is_encrypted:
            gap(result, "encrypted_main_not_run")
            break
        inspect_dylib(result, name, raw, root, bundle, media)


def inspect_package(path: Path, expected: str, platform: str, peer: Path | None = None) -> Row:
    raw = bounded(path, 512 << 20)
    if sha(raw) != expected:
        raise Gap("sample_hash_mismatch")
    pkg = Package(raw, platform)
    result: Row = {
        "schema": "upload-config/1",
        "sample_sha256": expected,
        "platform": platform,
        "targets": [],
        "libraries": [],
        "dex": [],
        "gaps": [],
        "network_access": False,
        "scope": "offline_candidates",
        "members": len(pkg.entries),
        "configuration_files_scanned": 0,
    }
    media = {}
    media_bytes = 0
    for name, e in sorted(pkg.entries.items()):
        if not name.startswith(pkg.root):
            continue
        try:
            if platform == "android" and re.fullmatch(r"classes\d*\.dex", name):
                android.dex(result, name, pkg.read(name))
            elif platform == "android" and name.endswith(".so"):
                android.native(result, name, pkg.read(name))
            elif resources.interesting(name):
                if e.file_size > 512 << 10:
                    if platform == "ios" and pkg.large_image(result, e):
                        continue
                    result["large_resources_excluded"] = (
                        result.get("large_resources_excluded", 0) + 1
                    )
                    gap(result, "config_size_limit")
                    continue
                data = pkg.read(name, 512 << 10)
                if platform == "ios" and (
                    name.startswith(pkg.root + "Frameworks/") or "/" not in name[len(pkg.root) :]
                ):
                    if media_bytes + len(data) <= 16 << 20:
                        media[name] = data
                        media_bytes += len(data)
                    else:
                        gap(result, "resource_map_limit")
                resources.inspect(result, name, data)
                result["configuration_files_scanned"] += 1
        except Gap as exc:
            gap(result, str(exc))
    if platform == "ios":
        try:
            _ios(result, pkg, media)
        except Gap as exc:
            gap(result, str(exc))
    if peer:
        try:
            result["comparison"] = compare(pkg, peer, platform)
        except (Gap, OSError, ValueError, zipfile.BadZipFile):
            gap(result, "comparison_unavailable")
    if platform == "android":
        for row in result["targets"]:
            if row["source"] == "native_window":
                markers = {m for names in row["markers"].values() for m in names}
                row["dex_references"] = [
                    {"member": d["member"], "method_id": m["method_id"]}
                    for d in result["dex"]
                    for m in d["methods"]
                    if m["name"] in markers
                ][:48]
    elif "comparison" in result:
        different = {d["member"]: d["sha256"] for d in result["comparison"]["changed"]}
        for lib in result["libraries"]:
            for read in lib.get("reads", []):
                if different.get(read["member"]) == read["sha256"]:
                    read["changed_from_peer"] = True
    result["unique_ips"] = sorted({q["ip"] for q in result["targets"] if q["ip"]})
    result["status"] = "partial" if result["gaps"] else "hit" if result["targets"] else "no_match"
    return result


def main() -> None:
    try:
        path, digest, platform, peer, trace, vdex, bundle = sys.argv[1:]
        data = inspect_package(Path(path), digest, platform, Path(peer) if peer else None)
        if trace:
            from .trace import review

            try:
                review(data, Path(trace), Path(vdex) if vdex else None, bundle)
            except Gap as exc:
                gap(data, str(exc))
            except Exception:
                gap(data, "invalid_trace")
            if data["gaps"]:
                data["status"] = "partial"
    except Gap as exc:
        data = {"status": "failed", "gaps": [str(exc)]}
    except Exception:
        data = {"status": "failed", "gaps": ["invalid_or_unsupported_input"]}
    print(json.dumps(data, ensure_ascii=True, allow_nan=False))


if __name__ == "__main__":
    main()
