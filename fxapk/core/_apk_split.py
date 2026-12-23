"""Split APK（.apks / 目录）载入：成员枚举、签名者核验与清单身份比对（自 ``fxapk.core.apk`` 拆出）。"""

from __future__ import annotations

import importlib
import hashlib
import logging
import os
import re
import stat
import struct
import tempfile
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from fxapk.core import tools
from fxapk.core.dex_records import DecodeLimits, collect_dex_records
from fxapk.core.observations import DexStringRecord
from fxapk.core.models import (
    AnalysisConfig,
    CertInfo,
    Component,
    ComponentSet,
)

if TYPE_CHECKING:
    from fxapk.core.snapshot import SnapshotContext
    import fxapk.core.apk as _facade_module

logger = logging.getLogger("fxapk.core.apk")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.core.apk``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.core.apk``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.core.apk")


_SPLIT_PREFIX = "__fxapk_splits__"


_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _split_input(path: Path) -> bool:
    return path.suffix.lower() in {".xapk", ".apks"} or path.is_dir()


def _anchored_split_dirs_supported() -> bool:
    return _facade().os.name == "nt" or (_facade().os.open in _facade().os.supports_dir_fd and _facade().os.stat in _facade().os.supports_dir_fd
            and _facade().os.stat in _facade().os.supports_follow_symlinks and _facade().os.scandir in _facade().os.supports_fd
            and all(hasattr(_facade().os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")))


@contextmanager
def _open_split_directory(path: Path, expected: os.stat_result) -> Iterator[int | Path]:
    if not _facade()._anchored_split_dirs_supported():
        raise _facade().ApkParseError("Secure split directory handles are unavailable; use a split archive.")
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise _facade().ApkParseError("Split directory parent traversal is not supported.")
    if _facade().os.name == "nt":
        from fxapk.core.evidence_archive import _name, _regular, _windows_split_pin

        if not re.fullmatch(r"[A-Za-z]:\\", absolute.anchor):
            raise _facade().ApkParseError("Split directory requires a local drive path.")
        if len(absolute.parts) > 128:
            raise _facade().ApkParseError("Split directory path depth budget exceeded.")
        # Keep the entire path chain pinned, not just its leaf. No path-based
        # enumeration or child open can traverse a replaced ancestor.
        with ExitStack() as pins:
            current = Path(absolute.anchor)
            for part in ("", *absolute.parts[1:]):
                if part:
                    _name(part)
                    current /= part
                before = expected if current == absolute else _regular(current, directory=True)
                pins.enter_context(_windows_split_pin(current, before, directory=True))
            yield absolute
        return
    flags = _facade().os.O_RDONLY | getattr(_facade().os, "O_DIRECTORY") | getattr(_facade().os, "O_NOFOLLOW")
    fd = _facade().os.open(absolute.anchor, flags)
    try:
        for part in absolute.parts[1:]:
            before = _facade().os.stat(part, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(before.st_mode) or not before.st_ino:
                raise _facade().ApkParseError("Split directory identity could not be established.")
            child = _facade().os.open(part, flags, dir_fd=fd)
            try:
                opened = _facade().os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise _facade().ApkParseError("Split directory identity changed.")
            except BaseException:
                _facade().os.close(child)
                raise
            _facade().os.close(fd)
            fd = child
        opened = _facade().os.fstat(fd)
        if not expected.st_ino or (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
            raise _facade().ApkParseError("Split directory identity changed.")
        yield fd
    finally:
        _facade().os.close(fd)


def _split_payloads(path: Path, deadline: float) -> tuple[dict[str, bytes], str, str]:
    from fxapk.core.evidence_archive import (
        BoundedApkZip, Limits, _identity, _key, _name, _regular, _windows_split_pin, read_bounded_regular_file,
    )

    if path.is_dir():
        directory_info = _regular(path, directory=True)
        with _facade()._open_split_directory(path, directory_info) as fd:
            def inventory() -> dict[str, os.stat_result]:
                paths: dict[str, os.stat_result] = {}
                with _facade().os.scandir(fd) as children:
                    for index, child in enumerate(children):
                        if index >= _facade()._SPLIT_ENTRY_LIMIT or time.monotonic() > deadline:
                            raise _facade().ApkParseError("Split directory entry or time budget exceeded.")
                        candidate = child.name.rstrip(" .") if isinstance(fd, Path) else child.name
                        if Path(candidate).suffix.lower() == ".apk":
                            name = _name(child.name)
                            if name in paths:
                                raise _facade().ApkParseError("Split directory has ambiguous names.")
                            if isinstance(fd, Path):
                                paths[name] = _regular(fd / name)
                            else:
                                info = _facade().os.stat(name, dir_fd=fd, follow_symlinks=False)
                                if not stat.S_ISREG(info.st_mode) or not info.st_ino:
                                    raise _facade().ApkParseError("Split directory APK is not a regular file.")
                                if info.st_ino != child.inode():
                                    raise _facade().ApkParseError("Split directory APK identity changed.")
                                paths[name] = info
                if not 2 <= len(paths) <= _facade()._SPLIT_COUNT_LIMIT or len({_key(n) for n in paths}) != len(paths):
                    raise _facade().ApkParseError("Split directory has an invalid APK count or ambiguous names.")
                return paths

            anchored_info = directory_info if isinstance(fd, Path) else _facade().os.fstat(fd)
            paths = inventory()
            payloads: dict[str, bytes] = {}
            remaining = _facade()._SPLIT_TOTAL_BYTES
            with ExitStack() as pins:
                for name, expected in sorted(paths.items()):
                    if time.monotonic() > deadline:
                        raise _facade().ApkParseError("Split directory time budget exceeded.")
                    cap = min(_facade()._SPLIT_APK_BYTES, remaining)
                    if isinstance(fd, Path):
                        if expected.st_size > cap:
                            raise _facade().ApkParseError("Split directory APK byte budget exceeded.")
                        stream = pins.enter_context(_windows_split_pin(fd / name, expected))
                        assert stream is not None
                        raw = stream.read(expected.st_size + 1)
                        if len(raw) != expected.st_size or _identity(_facade().os.fstat(stream.fileno())) != _identity(expected):
                            raise _facade().ApkParseError("Split directory APK identity changed.")
                    else:
                        raw = read_bounded_regular_file(Path(name), cap, dir_fd=fd, expected=expected)
                    remaining -= len(raw)
                    payloads[name] = raw
                after = inventory()
                final_info = _regular(fd, directory=True) if isinstance(fd, Path) else _facade().os.fstat(fd)
                if (after.keys() != paths.keys()
                        or any(_identity(after[n]) != _identity(i) for n, i in paths.items())
                        or _identity(final_info) != _identity(anchored_info)):
                    raise _facade().ApkParseError("Split directory inventory changed.")
        return payloads, "", "directory"
    for parent in reversed(path.absolute().parents):
        _regular(parent, directory=True)
    raw = read_bounded_regular_file(path, _facade()._SPLIT_TOTAL_BYTES)
    kind = path.suffix.lower()[1:]
    archive = BoundedApkZip(raw, Limits(
        archive_bytes=_facade()._SPLIT_TOTAL_BYTES, total_bytes=_facade()._SPLIT_TOTAL_BYTES,
        member_bytes=_facade()._SPLIT_APK_BYTES, members=512, metadata_bytes=1024**2,
    ), deadline)
    names = sorted(name for name in archive.files if name.lower().endswith(".apk"))
    if not 2 <= len(names) <= _facade()._SPLIT_COUNT_LIMIT:
        raise _facade().ApkParseError("Split archive must contain one bounded set of APKs.")
    return {name: archive.read(name, _facade()._SPLIT_APK_BYTES) for name in names}, hashlib.sha256(raw).hexdigest(), kind


def _verified_split_signer(
    command: tuple[list[str], dict[str, str]], staging: Path, deadline: float,
) -> tuple[str, list[str]]:
    """Verify content, not just the presence of a signer certificate.

    First verify the full supported range with warnings treated as errors.
    Then compare the signer selected by each API window with that result.
    """
    prefix, injected_env = command

    def verify(min_sdk: str, *, legacy: bool = False, v3_verified: bool = False) -> tuple[str, str]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _facade().ApkParseError("Split verification time budget exceeded.")
        args = [*prefix, "verify", "--verbose", "--print-certs",
                *([] if legacy else ["-Werr"]), "--min-sdk-version", min_sdk,
                *(["--max-sdk-version", "27"] if legacy else []), str(staging.absolute())]
        # Windows batch launchers may interpret shell syntax even without shell=True.
        if _facade().os.name == "nt" and Path(prefix[0]).suffix.lower() in {".bat", ".cmd"}:
            if any(re.search(r'[&|<>^%!()"\r\n]', arg) for arg in args):
                raise _facade().ApkParseError("Split verifier batch launcher path is not supported.")
        proc = _facade().proctree.run_owned(
            args, env={**_facade().os.environ, **injected_env}, timeout=min(15, remaining),
            max_stdout_bytes=64 * 1024, max_stderr_bytes=64 * 1024,
        )
        if not proc.ownership_complete or not proc.termination_complete or proc.forced_tree_kill:
            raise _facade().ApkParseError("Split verifier process-tree ownership or cleanup was not verified.")
        if proc.timed_out or proc.reason_codes:
            raise _facade().ApkParseError("Split verifier execution did not complete within its capture policy.")
        if proc.returncode or not re.search(r"^Number of signers: 1\s*$", proc.stdout, re.M):
            raise _facade().ApkParseError("Split signature invalid or signer identity ambiguous.")
        # apksigner 35 reports v2's signed reference to v3 as unknown when
        # the window excludes API 28. Do not waive a nonzero verifier exit.
        legacy_warning = (
            "WARNING: APK Signature Scheme v2 signer #1: APK Signature Scheme v2 signer: "
            "0 references unknown APK signature scheme ID: 3"
        )
        diagnostics = [line for line in proc.stdout.splitlines() if line.lstrip().startswith(("WARNING", "ERROR"))]
        if proc.stderr or (diagnostics and not (legacy and v3_verified and diagnostics == [legacy_warning])):
            raise _facade().ApkParseError("Split signature verifier reported an unexpected diagnostic.")
        lines = proc.stdout.splitlines()
        digest_lines = [line for line in lines if " certificate SHA-256 digest:" in line]
        stamp_lines = [
            line for line in digest_lines
            if re.fullmatch(r"Source Stamp Signer:? certificate SHA-256 digest: [0-9a-fA-F]{64}", line)
        ]
        if stamp_lines:
            stamp_status = [line for line in lines if line.startswith("Verified for SourceStamp:")]
            if len(stamp_lines) != 1 or stamp_status != ["Verified for SourceStamp: true"]:
                raise _facade().ApkParseError("Split signer certificate could not be verified.")
            # Source Stamp authenticates distribution, not the app's signing identity.
            digest_lines.remove(stamp_lines[0])
        if len(digest_lines) != 1:
            raise _facade().ApkParseError("Split signer certificate could not be verified.")
        # Build Tools 37 identifies the signer by its signature scheme in each API window.
        cert = re.fullmatch(
            r"(?:Signer #1|V2 Signer:|V3\.0 Signer:) certificate SHA-256 digest: ([0-9a-fA-F]{64})",
            digest_lines[0],
        )
        if cert is None:
            raise _facade().ApkParseError("Split signer certificate could not be verified.")
        return cert.group(1).lower(), proc.stdout

    def scheme(output: str, version: str) -> bool:
        return bool(re.search(rf"^Verified using {re.escape(version)} scheme .*: true\s*$", output, re.M))

    signer, full = verify("24")
    v3 = scheme(full, "v3")
    legacy_signer, legacy = verify("24", legacy=True, v3_verified=v3)
    current, output = verify("28")
    if (signer != legacy_signer or signer != current or not scheme(full, "v2")
            or not scheme(legacy, "v2") or scheme(legacy, "v3")
            or v3 != scheme(output, "v3") or not (v3 or scheme(output, "v2"))
            or any(scheme(result, "v3.1") for result in (full, legacy, output))):
        raise _facade().ApkParseError("Split signer is not supported consistently across signature schemes.")
    schemes = ["v2"]
    if v3:
        schemes.append("v3")
    return signer, schemes


def _require_unrotated_v3(parsed: Any) -> None:
    """Reject SDK-specific v3 signers and embedded proof-of-rotation records."""
    parsed.parse_v3_signing_block()
    signers = parsed._v3_signing_data
    if len(signers) != 1:
        raise _facade().ApkParseError("Split v3 signer identity is ambiguous across SDK versions.")
    attrs = signers[0].signed_data.additional_attributes
    if not isinstance(attrs, bytes):
        raise _facade().ApkParseError("Split v3 signer attributes could not be verified.")
    offset = 0
    while offset < len(attrs):
        if len(attrs) - offset < 8:
            raise _facade().ApkParseError("Split v3 signer attributes are invalid.")
        size, attr_id = struct.unpack_from("<II", attrs, offset)
        if not 4 <= size <= len(attrs) - offset - 4:
            raise _facade().ApkParseError("Split v3 signer attributes are invalid.")
        if attr_id == 0x3BA06F8C:
            raise _facade().ApkParseError("Split v3 signer rotation is not supported.")
        offset += size + 4


@dataclass
class _VerifiedSplit:
    split_id: str
    path: str
    sha256: str
    manifest: Any
    files: dict[str, bytes]


_AXML_ABSENT = 0xFFFFFFFF


def _preflight_split_manifest(raw: bytes) -> None:
    """Bound the binary structure and referenced text before invoking androguard.

    The ZIP byte limit alone does not bound repeated string references or the
    namespace maps copied into element nodes. Styles are not needed for manifest
    identity and are intentionally unsupported here.
    """
    def require(condition: bool) -> None:
        if not condition:
            raise _facade().ApkParseError("Split Android manifest exceeds the compiled XML policy.")

    require(36 <= len(raw) <= _facade()._SPLIT_MANIFEST_BYTES)
    require(struct.unpack_from("<HHI", raw) == (_facade()._AXML_TYPE, 8, len(raw)))
    pool_type, header, size, count, styles, flags, start, style_start = struct.unpack_from("<HH6I", raw, 8)
    require(pool_type == 1 and header == 28 and size % 4 == 0 and size <= len(raw) - 8
            and 0 < count <= 8192 and not styles and not style_start
            and flags & ~0x101 == 0 and 28 + 4 * count == start < size)

    work = _facade()._SPLIT_AXML_WORK

    def charge(amount: int) -> None:
        nonlocal work
        work -= amount
        require(work >= 0)

    pool_end = 8 + size
    lengths: list[int] = []
    utf8 = bool(flags & 0x100)
    unit = 1 if utf8 else 2

    def length_at(pos: int) -> tuple[int, int]:
        # Androguard reads both units even for a short length prefix.
        require(pos + 2 * unit <= pool_end)
        value = int.from_bytes(raw[pos:pos + unit], "little")
        pos += unit
        high = 1 << (unit * 8 - 1)
        if value & high:
            upper = value ^ high
            # Android packs the UTF-8 high bits at shift 7. Androguard
            # shifts by 8. Accept only lengths both will interpret alike.
            require(not utf8 or upper == 0)
            value = (upper << (8 * unit)) | int.from_bytes(raw[pos:pos + unit], "little")
            pos += unit
            require(value >= high)
        return value, pos

    for index in range(count):
        offset, = struct.unpack_from("<I", raw, 36 + index * 4)
        length, pos = length_at(8 + start + offset)
        encoded, pos = length_at(pos) if utf8 else (length * 2, pos)
        end = pos + encoded
        require(length <= 4096 and encoded <= 16384 and end + unit <= pool_end
                and raw[end:end + unit] == bytes(unit))
        charge(encoded + 16)
        try:
            decoded = raw[pos:end].decode("utf-8" if utf8 else "utf-16-le")
        except UnicodeError as exc:
            raise _facade().ApkParseError("Invalid split manifest string encoding.") from exc
        require(sum(1 + (ord(char) > 0xFFFF) for char in decoded) == length and "\0" not in decoded)
        lengths.append(encoded + 16)

    def ref(index: int, *, optional: bool = False) -> int:
        if optional and index == _AXML_ABSENT:
            return 0
        require(index < count)
        cost = lengths[index]
        charge(cost)
        return cost

    pos = pool_end
    nodes: list[tuple[int, int]] = []
    namespaces: list[tuple[int, int, int, int]] = []
    root_seen = False
    chunks = 0
    while pos < len(raw):
        chunks += 1
        require(chunks <= 8192 and len(raw) - pos >= 8)
        kind, header, size = struct.unpack_from("<HHI", raw, pos)
        require(header <= size <= len(raw) - pos and size % 4 == 0)
        if kind == 0x0180:
            require(pos == pool_end and header == 8 and (size - 8) // 4 <= count)
        else:
            require(header == 16 and size >= 24)
            comment, = struct.unpack_from("<I", raw, pos + 12)
            ref(comment, optional=True)
            first, second = struct.unpack_from("<II", raw, pos + 16)
            if kind in {0x0100, 0x0101}:
                require(size == 24)
                ns_cost = ref(first, optional=True) + ref(second)
                if kind == 0x0100:
                    require(len(namespaces) < 16)
                    namespaces.append((first, second, len(nodes), ns_cost))
                else:
                    require(bool(namespaces) and namespaces[-1][:3] == (first, second, len(nodes)))
                    namespaces.pop()
            elif kind in {_facade()._RES_XML_START_ELEMENT, 0x0103}:
                ref(first, optional=True)
                ref(second)
                if kind == _facade()._RES_XML_START_ELEMENT:
                    require(size >= 36 and len(nodes) < 64 and (bool(nodes) or not root_seen))
                    offset, stride, attrs, id_idx, class_idx, style_idx = struct.unpack_from("<6H", raw, pos + 24)
                    require(offset == stride == 20 and attrs <= 128 and size == 36 + attrs * 20
                            and max(id_idx, class_idx, style_idx) <= attrs)
                    ns_work = sum(item[3] for item in namespaces)
                    charge(ns_work * (1 + attrs) + 64)
                    for index in range(attrs):
                        ns, name, value, width, reserved, dtype, data = struct.unpack_from(
                            "<IIIHBBI", raw, pos + 36 + index * 20,
                        )
                        require(width == 8 and reserved == 0)
                        ref(ns, optional=True)
                        ref(name)
                        ref(value, optional=True)
                        if dtype == 3:
                            ref(data)
                    nodes.append((first, second))
                    root_seen = True
                else:
                    require(size == 24 and bool(nodes) and nodes[-1] == (first, second))
                    nodes.pop()
            else:
                # Compiled manifests do not need text nodes or extension chunks.
                require(False)
        pos += size
    require(root_seen and not nodes and not namespaces)


def _split_identity_attributes(raw: bytes) -> dict[str, tuple[int, int | str]]:
    """Read root identity before the XML projection can collapse attributes."""
    from androguard.core.axml import AXMLParser

    parser = AXMLParser(raw)
    absent = 0xFFFFFFFF
    if (not parser.is_valid() or len(raw) < 8
            or struct.unpack_from("<HHI", raw) != (_facade()._AXML_TYPE, 8, len(raw))):
        raise _facade().ApkParseError("Invalid split Android manifest header.")

    def string(index: int) -> str:
        if index >= len(parser.sb):
            raise _facade().ApkParseError("Invalid split manifest string reference.")
        return parser.sb[index]

    pos = 8
    while pos + 8 <= len(raw):
        chunk, header, size = struct.unpack_from("<HHI", raw, pos)
        if not 8 <= header <= size <= len(raw) - pos:
            break
        if chunk == _facade()._RES_XML_START_ELEMENT:
            if header != 16 or size < 36:
                break
            ns, tag, offset, stride, count = struct.unpack_from("<IIHHH", raw, pos + header)
            if ns != absent or string(tag) != "manifest" or offset != 20 or stride != 20:
                break
            first = pos + header + offset
            if first + stride * count > pos + size:
                break
            values: dict[str, tuple[int, int | str]] = {}
            for index in range(count):
                ns, name_idx, raw_idx, value_size, reserved, kind, data = struct.unpack_from(
                    "<IIIHBBI", raw, first + stride * index,
                )
                name = string(name_idx)
                if name not in {"package", "split", "versionCode", "versionCodeMajor"}:
                    continue
                is_string = name in {"package", "split"}
                ns_ok = ns == absent if is_string else ns != absent and string(ns) == _ANDROID_NS[1:-1]
                if not ns_ok or name in values or value_size != 8 or reserved:
                    raise _facade().ApkParseError("Split manifest identity attribute is ambiguous or malformed.")
                if is_string and kind == 0x03:
                    value = string(data)
                    if raw_idx != absent and string(raw_idx) != value:
                        raise _facade().ApkParseError("Split manifest identity string values disagree.")
                    values[name] = (kind, value)
                elif not is_string and kind in {0x10, 0x11}:
                    values[name] = (kind, data)
                else:
                    raise _facade().ApkParseError("Split manifest identity attribute has an invalid type.")
            return values
        pos += size
    raise _facade().ApkParseError("Invalid split Android manifest root.")


def _split_manifest(raw: bytes) -> tuple[Any, str, str, tuple[str, str]]:
    from androguard.core.axml import AXMLPrinter, format_value

    _preflight_split_manifest(raw)
    identity = _split_identity_attributes(raw)
    printer = AXMLPrinter(raw)
    root = printer.get_xml_obj()
    if not printer.is_valid() or printer.is_packed() or root is None or root.tag != "manifest":
        raise _facade().ApkParseError("Invalid split Android manifest.")
    package = root.get("package", "")
    split_id = root.get("split", "")
    version: list[str] = []
    for name in ("versionCode", "versionCodeMajor"):
        projected = root.get(_ANDROID_NS + name)
        if name not in identity and name == "versionCodeMajor" and projected is None:
            version.append("0")
            continue
        kind, data = identity.get(name, (0, ""))
        if not isinstance(data, int) or format_value(kind, data) != projected:
            raise _facade().ApkParseError("Split manifest version identity could not be established.")
        version.append(str(data))
    if (not _facade()._looks_like_package(package) or identity.get("package") != (0x03, package)
            or ("split" in identity) != ("split" in root.attrib)
            or ("split" in identity and (identity["split"] != (0x03, split_id)
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", split_id)))):
        raise _facade().ApkParseError("Split package or split ID could not be established.")
    return root, package, split_id, (version[0], version[1])


def _split_static_manifest(splits: list[_VerifiedSplit], package: str) -> tuple[str, list[str], ComponentSet]:
    from copy import deepcopy

    import lxml.etree as etree

    base = deepcopy(splits[0].manifest)
    application = base.find("application")
    component_types = {"activity": "activities", "activity-alias": "activities", "service": "services",
                       "receiver": "receivers", "provider": "providers"}
    components: dict[tuple[str, str], bool] = {}
    permissions: set[str] = set()
    for split in splits:
        root = split.manifest
        for node in root:
            if node.tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}:
                name = node.get(_ANDROID_NS + "name")
                if name:
                    permissions.add(name)
                if split.split_id:
                    base.append(deepcopy(node))
        for app in root.findall("application"):
            for node in app:
                if node.tag in component_types:
                    name = node.get(_ANDROID_NS + "name")
                    if name:
                        key = (node.tag, _facade()._resolve_name(name, package))
                        exported = node.get(_ANDROID_NS + "exported")
                        declared = (exported == "true" if exported in {"true", "false"}
                                    else node.find("intent-filter") is not None)
                        components[key] = components.get(key, False) or declared
                if split.split_id:
                    if application is None:
                        application = etree.SubElement(base, "application")
                    application.append(deepcopy(node))
    result = ComponentSet()
    for (kind, name), exported in sorted(components.items()):
        getattr(result, component_types[kind]).append(Component(name=name, kind=kind, exported=exported))
    return etree.tostring(base, encoding="unicode"), sorted(permissions), result


def _load_split_bundle(path: Path, config: AnalysisConfig) -> SnapshotContext:
    from fxapk.core.evidence_archive import ArchiveError, BoundedApkZip, Limits, _key
    from fxapk.core.snapshot import SnapshotContext

    deadline = time.monotonic() + 90
    try:
        payloads, sample_digest, kind = _split_payloads(path, deadline)
        # Parse only central/local ZIP layout before invoking the external verifier.
        inspected: dict[str, BoundedApkZip] = {}
        entries, total, dex_count, dex_bytes = 0, 0, 0, 0
        for name, raw in payloads.items():
            archive = BoundedApkZip(raw, Limits(
                archive_bytes=_facade()._SPLIT_APK_BYTES, total_bytes=_facade()._SPLIT_TOTAL_BYTES,
                member_bytes=_facade()._SPLIT_APK_BYTES, members=_facade()._SPLIT_ENTRY_LIMIT, metadata_bytes=2 * 1024**2,
            ), deadline)
            entries += archive.member_count
            total += archive.total_bytes
            dex_sizes = [item.file_size for member, item in archive.files.items() if _facade()._is_dex_entry_name(member)]
            dex_count += len(dex_sizes)
            dex_bytes += sum(dex_sizes)
            if (entries > _facade()._SPLIT_ENTRY_LIMIT or total > _facade()._SPLIT_TOTAL_BYTES or dex_count > _facade()._DEX_COUNT_LIMIT
                    or dex_bytes > _facade()._DEX_TOTAL_LIMIT_BYTES or max(dex_sizes, default=0) > _facade()._DEX_SINGLE_LIMIT_BYTES):
                raise _facade().ApkParseError("Split aggregate ZIP or DEX budget exceeded.")
            inspected[name] = archive

        command = tools.resolve_apksigner()
        if command is None:
            raise _facade().ApkParseError("Static split verification requires apksigner on PATH.")
        baseline = _facade().hiddenapi_flags_snapshot()
        _facade()._silence_androguard_logging()
        _facade()._install_axml_nsmap_shim()
        from androguard.core.apk import APK
        from androguard.core.dex import DEX

        splits: list[_VerifiedSplit] = []
        expected: tuple[str, tuple[str, str], str] | None = None
        signer_schemes: list[str] = []
        certs: list[CertInfo] = []
        split_ids: set[str] = set()
        for name, archive in inspected.items():
            raw = payloads[name]
            # Validate the actual expanded spans before passing any bytes to
            # apksigner. The checked members are reused for the merged view.
            checked = {member: archive.read(
                member, _facade()._SPLIT_MANIFEST_BYTES if member == "AndroidManifest.xml" else _facade()._SPLIT_APK_BYTES,
            ) for member in sorted(archive.files)}
            root, package, split_id, version = _facade()._split_manifest(checked["AndroidManifest.xml"])
            fd, filename = tempfile.mkstemp(prefix="fxapk-split-", suffix=".apk")
            apk_file = Path(filename)
            try:
                with _facade().os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                signer, schemes = _facade()._verified_split_signer(command, apk_file, deadline)
            finally:
                apk_file.unlink(missing_ok=True)
            identity = (package, version, signer)
            if expected is not None and expected != identity:
                raise _facade().ApkParseError("Split package, version, or verified signer does not match.")
            if _key(split_id) in split_ids:
                raise _facade().ApkParseError("Split set is ambiguous: duplicate split ID or multiple bases.")
            split_ids.add(_key(split_id))
            expected = identity
            # Reject newer schemes even when an older verifier omits them.
            parsed = APK(cast(Any, raw), raw=True, skip_analysis=True)
            if parsed.is_signed_v31() or (parsed.is_signed_v3() and "v3" not in schemes):
                raise _facade().ApkParseError("Split signer uses a scheme that could not be verified consistently.")
            if "v3" in schemes:
                _require_unrotated_v3(parsed)
            if not split_id:
                matches = [cert for cert in parsed.get_certificates_v2() if cert.sha256.hex() == signer]
                if not matches:
                    raise _facade().ApkParseError("Verified base certificate could not be read.")
                certs = [_facade().ApkContext._to_certinfo(matches[0], schemes)]
            signer_schemes = sorted(set(schemes) if not signer_schemes else set(signer_schemes) & set(schemes))
            splits.append(_VerifiedSplit(split_id, name, hashlib.sha256(raw).hexdigest(), root, checked))
        if expected is None or "" not in split_ids:
            raise _facade().ApkParseError("Split set requires exactly one base manifest.")

        splits.sort(key=lambda split: split.split_id)
        package, _, signer = expected
        if not sample_digest:
            # Domain-separated digest of the directory's canonical split inventory.
            digest = hashlib.sha256(b"fxapk-split-directory-v1\0")
            for split in splits:
                digest.update(split.path.encode("utf-8") + b"\0" + bytes.fromhex(split.sha256))
            sample_digest = digest.hexdigest()
        files: dict[str, bytes] = {}
        file_sources: dict[str, dict[str, str]] = {}
        claimed: set[str] = set()
        claimed_parents: set[str] = set()
        dex_sources: list[tuple[Any, dict[str, Any]]] = []
        failures: list[dict[str, str]] = []
        from fxapk.core.dex_string_deobf import DeobfBudget

        split_deobf_budget = DeobfBudget()
        split_deobf_records: list[DexStringRecord] = []
        split_deobf_elapsed_ms = 0.0
        split_deobf_exhausted = False
        for split in splits:
            for name, data in split.files.items():
                if _key(name.split("/", 1)[0]) == _key(_SPLIT_PREFIX):
                    raise _facade().ApkParseError("Split member uses the reserved merged-view namespace.")
                path_key = _key(name)
                parts = name.split("/")
                parents = [_key("/".join(parts[:i])) for i in range(1, len(parts))]
                # Keep base paths canonical. Preserve alternate bytes at a
                # stable, split-qualified path instead of overwriting an entry.
                conflict = path_key in claimed or path_key in claimed_parents or any(
                    parent in claimed for parent in parents
                )
                if split.split_id and (conflict or _facade()._is_dex_entry_name(name)):
                    view = f"{_SPLIT_PREFIX}/{split.split_id}/{name}"
                else:
                    view = name
                    claimed.add(path_key)
                    claimed_parents.update(parents)
                files[view] = data
                source = {"split_id": split.split_id, "split_member_path": name, "split_sha256": split.sha256}
                file_sources[view] = source
                if _facade()._is_dex_entry_name(name):
                    dex_hash = hashlib.sha256(data).hexdigest()
                    try:
                        dex = DEX(data)
                    except Exception as exc:  # noqa: BLE001 - same degradation as regular APK
                        logger.debug("Split DEX parser rejected a member (%s)", type(exc).__name__)
                        failures.append({"path": view, "sha256": dex_hash, "error_type": type(exc).__name__, **source})
                    else:
                        dex_provenance = {
                            "sample_sha256": sample_digest, "source_kind": "main",
                            "member_path": view, "member_sha256": dex_hash,
                            "member_resolution": "split-member", "extractor": "androguard-string-data-v1",
                            **source,
                        }
                        dex_sources.append((dex, dex_provenance))
                        d_recs, d_stats = _facade()._run_dex_string_deobf(
                            data, view, split_deobf_budget, base_provenance=dex_provenance,
                        )
                        if d_recs:
                            split_deobf_records.extend(d_recs)
                        split_deobf_elapsed_ms += float(d_stats.get("elapsed_ms", 0.0) or 0.0)
                        if d_stats.get("budget_exhausted"):
                            split_deobf_exhausted = True
        split_limits = DecodeLimits()
        records, decode_report = collect_dex_records(dex_sources, split_limits)
        records, decode_report = _facade()._merge_deobf_records(
            records,
            decode_report,
            split_deobf_records,
            split_limits,
            elapsed_ms=split_deobf_elapsed_ms,
            budget_exhausted=split_deobf_exhausted,
        )
        manifest, permissions, components = _split_static_manifest(splits, package)
        file_list = sorted(files)
        ctx = SnapshotContext(
            package_name=package, manifest_xml=manifest, platform="android", config=config,
            apk_path="", extra_dex_paths=[], jadx_cache_root=None, jadx_baseline_index=None,
            permissions=permissions, components=components, dex_strings=(), records=records,
            file_list=file_list, native_libs=[name for name in file_list if name.endswith(".so")],
            certificates=certs, files=files,
            declared_sizes={name: len(data) for name, data in files.items()},
            sample_sha256=sample_digest, dex_available=bool(dex_sources), dex_decode_report=decode_report,
            main_dex_report={
                "requested": dex_count, "loaded": len(dex_sources), "failed": len(failures),
                "enumeration_failed": False, "duplicate_names": False,
                "complete": not failures, "failure_samples": failures[:_facade()._MAX_EXTRA_DEX_FAILURE_SAMPLES],
                "split_bundle": {
                    "input_kind": kind, "outer_metadata_used_for_identity": False,
                    "manifest_view": "static_declarations_not_install_merge",
                    "verified_signer_sha256": signer, "common_signature_schemes": signer_schemes,
                    "verified_min_sdk": 24,
                    "file_sources": file_sources,
                    "members": [{"split_id": split.split_id, "path": split.path, "sha256": split.sha256}
                                for split in splits],
                },
            },
        )
        # The isolated worker consumes these same loader attributes before IPC.
        setattr(ctx, "_declared_sizes", ctx.declared_sizes)
        setattr(ctx, "hiddenapi_flags_baseline", baseline)
        return ctx
    except _facade().ApkParseError:
        raise
    except Exception as exc:  # noqa: BLE001 - normalize untrusted ZIP, AXML and verifier errors
        diagnostic = exc.code if isinstance(exc, ArchiveError) else type(exc).__name__
        raise _facade().ApkParseError(f"Static split input rejected ({diagnostic}).") from exc
