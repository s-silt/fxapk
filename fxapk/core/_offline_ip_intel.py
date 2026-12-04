"""Read-only, little-endian FXBGP002 routing and provider-prefix snapshots.

Each breadth-first radix tree has a child bitmap, a value bitmap, and the
preceding population counts for groups of 32 nodes. A /12 jump table caches
the last covering value above that depth. Singleton values point straight to
a fixed-width row; rare multiple matches point to an ordered list of rows.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import socket
import stat
import sys
import struct
import time
import unicodedata
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path



MAGIC = b"FXBGP002"
VERSION = 2
HEADER = struct.Struct("<8sHHIQQQ")
DIRECTORY = struct.Struct("<IIII")
BLOCK = struct.Struct("<QIII")
JUMP = struct.Struct("<II")
TREE_HEAD = struct.Struct("<IIII")
ASN = struct.Struct("<II2sBBIHHHH5I5H5H")
CLOUD = struct.Struct("<9I")
IX = struct.Struct("<II")
U32 = struct.Struct("<I")
U24 = struct.Struct("<HB")
SECTIONS = ("v4", "v6", "cloud4", "cloud6", "asns", "cloud_records",
            "bgp_groups", "bgp_members", "cloud_groups", "cloud_members",
            "rirs", "types", "cities", "presence", "ix_names", "strings")
HASH_AT = HEADER.size
HEADER_BYTES = HASH_AT + 32 + DIRECTORY.size * len(SECTIONS)
MAX_BYTES = 64 * 1024 * 1024
JUMP_BITS = 12
JUMP_COUNT = 1 << JUMP_BITS
LOW = tuple((1 << i) - 1 for i in range(65))
CLOUD_FIELDS = ("provider", "product", "region", "role", "source", "country", "city", "subdivision")
ROLES = frozenset(("cloud_vm", "cdn_edge", "waf_proxy", "object_storage", "serverless", "unknown"))
CAVEAT = ("AS-path adjacency is a collector observation. PeeringDB lists self-reported ASN "
          "presence. These records describe routing and registrations only.")
SOURCE = "offline_bgp_snapshot"


class SnapshotError(ValueError):
    """A stable machine-readable error for an unusable snapshot."""

    def __init__(self, code, detail=""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)

    def as_dict(self):
        return {"error": self.code, "detail": self.detail}


def require(condition, code, detail=""):
    if not condition:
        raise SnapshotError(code, detail)


def clean_string(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("expected text")
    text = "".join(" " if unicodedata.category(c).startswith("C") else c for c in value)
    return unicodedata.normalize("NFC", " ".join(text.split()))


def public_asn(n):
    return type(n) is int and 0 < n < 4_200_000_000 and n != 23456 and not 64496 <= n <= 131071


def digest_zeroed(data):
    with memoryview(data) as view:
        digest = hashlib.sha256(view[:HASH_AT])
        digest.update(bytes(32))
        digest.update(view[HASH_AT + 32:])
        return digest.digest()


def _utc(epoch):
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OSError, OverflowError) as exc:
        raise SnapshotError("timestamp_out_of_range") from exc


def _child_presence(bits):
    # Fold pairs into even bits, then compact those bits into one uint32.
    n = (bits | (bits >> 1)) & 0x5555555555555555
    n = (n | (n >> 1)) & 0x3333333333333333
    n = (n | (n >> 2)) & 0x0F0F0F0F0F0F0F0F
    n = (n | (n >> 4)) & 0x00FF00FF00FF00FF
    n = (n | (n >> 8)) & 0x0000FFFF0000FFFF
    return (n | (n >> 16)) & 0xFFFFFFFF


class _Tree:
    def __init__(self, buf, base, size, nodes, prefixes, width, max_token):
        self.buf = buf
        self.width = width
        self.nodes = nodes
        self.prefixes = prefixes
        require(size >= TREE_HEAD.size, "tree_header")
        nn, pp, jump_bits, blocks = TREE_HEAD.unpack_from(buf, base)
        require((nn, pp, jump_bits, blocks) ==
                (nodes, prefixes, JUMP_BITS, (nodes + 31) // 32) and nodes >= 1, "tree_counts")
        self.jumps = base + TREE_HEAD.size
        self.blocks = self.jumps + JUMP.size * JUMP_COUNT
        self.values = self.blocks + BLOCK.size * blocks
        end = self.values + prefixes * 3
        # One zero pad permits a bounded uint32 read at the last uint24 token.
        require(end + 1 == base + size and buf[end] == 0, "tree_length")
        next_child, next_value = 1, 0
        for b in range(blocks):
            children, present, first_child, first_value = BLOCK.unpack_from(buf, self.blocks + BLOCK.size * b)
            slots = min(32, nodes - 32 * b)
            require((first_child, first_value) == (next_child, next_value), "tree_rank")
            require(children >> (2 * slots) == 0 and present >> slots == 0, "tree_padding")
            if nodes != 1 or prefixes:
                require((_child_presence(children) | present) == LOW[slots], "empty_leaf")
            next_child += children.bit_count()
            next_value += present.bit_count()
        require((next_child, next_value) == (nodes, prefixes), "tree_population")
        level_end = 1
        for depth in range(width + 1):
            if level_end == nodes:
                break
            following = self.child_rank(level_end)
            require(depth < width and level_end < following <= nodes, "tree_depth")
            level_end = following
        with memoryview(buf)[self.values:end] as packed:
            require(all(0 < (lo | hi << 16) <= max_token for lo, hi in U24.iter_unpack(packed)),
                    "tree_value_reference")
        require(buf[self.jumps:self.blocks] == self.make_jumps(), "tree_jump")

    def child_rank(self, node):
        block, slot = divmod(node, 32)
        children, _, base, _ = BLOCK.unpack_from(self.buf, self.blocks + block * BLOCK.size)
        return base + (children & LOW[slot * 2]).bit_count()

    def make_jumps(self):
        out = bytearray(JUMP_COUNT * JUMP.size)

        def visit(node, depth, path, best):
            if node >= 0:
                children, present, first, vals = BLOCK.unpack_from(self.buf, self.blocks + (node >> 5) * BLOCK.size)
                slot = node & 31
                if present & (1 << slot):
                    serial = vals + (present & LOW[slot]).bit_count()
                    token = U32.unpack_from(self.buf, self.values + 3 * serial)[0] & 0xFFFFFF
                    best = (token << 8) | depth
            if depth == JUMP_BITS or node < 0:
                copies = 1 << (JUMP_BITS - depth)
                at = path * copies * JUMP.size
                out[at:at + copies * JUMP.size] = JUMP.pack(node + 1, best) * copies
                return
            for bit in (0, 1):
                pos = 2 * slot + bit
                kid = first + (children & LOW[pos]).bit_count() if children & (1 << pos) else -1
                visit(kid, depth + 1, (path << 1) | bit, best)

        visit(0, 0, 0, 0)
        return out

    def probe(self, address):
        width = self.width
        node, best = JUMP.unpack_from(self.buf, self.jumps + (address >> (width - JUMP_BITS)) * JUMP.size)
        if not node:
            return best
        node -= 1
        block_at, value_at, buf = self.blocks, self.values, self.buf
        remaining = width - JUMP_BITS
        children, _, first, _ = BLOCK.unpack_from(buf, block_at + (node >> 5) * BLOCK.size)
        while remaining:
            remaining -= 1
            pos = 2 * (node & 31) + ((address >> remaining) & 1)
            if not children & (1 << pos):
                break
            node = first + (children & LOW[pos]).bit_count()
            children, present, first, vals = BLOCK.unpack_from(buf, block_at + (node >> 5) * BLOCK.size)
            slot = node & 31
            if present & (1 << slot):
                serial = vals + (present & LOW[slot]).bit_count()
                tok = U32.unpack_from(buf, value_at + 3 * serial)[0] & 0xFFFFFF
                best = (tok << 8) | (width - remaining)
        return best


class _Groups:
    def __init__(self, db, kind, rows):
        self.data = db._map
        self.rows = rows
        offsets, _, n, _ = db._sections[kind + "_groups"]
        members, _, count, _ = db._sections[kind + "_members"]
        self.offsets = offsets
        self.members = members
        self.count = n - 1
        require(n >= 1 and U32.unpack_from(self.data, offsets)[0] == 0, "group_start")
        end = 0
        for i in range(1, n):
            prev = end
            end = U32.unpack_from(self.data, offsets + 4 * i)[0]
            require(prev + 2 <= end <= count and end - prev <= 64, "group_range")
            last = 0
            for k in range(prev, end):
                ref = U32.unpack_from(self.data, members + 4 * k)[0]
                require(last < ref <= rows, "group_member")
                last = ref
        require(end == count and self.count + rows <= 0xFFFFFF, "group_count")

    def expand(self, token):
        if token <= self.rows:
            return (token,)
        i = token - self.rows - 1
        lo, hi = struct.unpack_from("<II", self.data, self.offsets + 4 * i)
        return struct.unpack_from(f"<{hi - lo}I", self.data, self.members + 4 * lo)


def local_snapshot_path(path: Path) -> Path:
    """Reject nonlocal and redirected paths before opening any snapshot."""
    path = Path(os.path.abspath(path))
    if os.name == "nt":
        import ctypes

        if not path.drive or path.drive.startswith(("\\\\", "//")):
            raise SnapshotError("non_local_snapshot")
        kernel = getattr(ctypes, "windll").kernel32
        if kernel.GetDriveTypeW(ctypes.c_wchar_p(path.anchor)) != 3:  # DRIVE_FIXED
            raise SnapshotError("non_local_snapshot")
    elif sys.platform.startswith("linux"):
        # Match mountpoints lexically, without touching the selected mount.
        try:
            with open("/proc/self/mountinfo", "rb") as mount_file:
                mount_info = mount_file.read(1_048_577)
        except OSError as exc:
            raise SnapshotError("locality_unavailable") from exc
        require(len(mount_info) <= 1_048_576, "mount_table_limit")
        mount_type = b""
        specificity = -1
        for row in mount_info.splitlines():
            left, marker, right = row.partition(b" - ")
            fields = left.split()
            fs = right.split()
            if not marker or len(fields) < 5 or not fs:
                continue
            point = Path(
                os.fsdecode(fields[4].replace(b"\\040", b" ").replace(b"\\011", b"\t")
                            .replace(b"\\012", b"\n").replace(b"\\134", b"\\"))
            )
            if path.is_relative_to(point) and len(point.parts) >= specificity:
                specificity = len(point.parts)
                mount_type = fs[0]
        if mount_type not in {b"ext4", b"xfs", b"btrfs", b"tmpfs", b"overlay", b"zfs", b"ext3", b"ext2",
                              b"f2fs", b"ramfs", b"vfat", b"exfat", b"ntfs3"}:
            raise SnapshotError("non_local_snapshot")
    else:
        raise SnapshotError("locality_unavailable")
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise SnapshotError("snapshot_redirected_path")
    return path


def _open_regular_local(path):
    path = local_snapshot_path(Path(path))
    if str(path).startswith(("\\\\", "//")):
        raise SnapshotError("non_local_snapshot")
    path_info = path.lstat()
    if (not stat.S_ISREG(path_info.st_mode)
            or getattr(path_info, "st_file_attributes", 0) & 0x400):
        raise SnapshotError("snapshot_not_regular")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(path_info, opened):
            raise SnapshotError("snapshot_not_regular")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _published_digest(path, explicit):
    path = Path(path)
    if path.name != "global_bgp_cloud.v1.bin":
        return explicit
    manifest = path.with_name("snapshot_manifest.v1.json")
    try:
        with _open_regular_local(manifest) as source:
            raw = source.read(16 * 1024 * 1024 + 1)
    except FileNotFoundError:
        require(os.environ.get("BGP_REQUIRE_PUBLISHED") != "1", "published_manifest_missing")
        return explicit
    require(len(raw) <= 16 * 1024 * 1024, "manifest_size")
    try:
        expected = json.loads(raw)["artifacts"][path.name]["sha256"]
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise SnapshotError("manifest_invalid") from exc
    require(isinstance(expected, str) and len(expected) == 64 and
            all(c in "0123456789abcdefABCDEF" for c in expected), "manifest_sha256")
    if explicit is not None:
        require(isinstance(explicit, str) and explicit.isascii() and
                hmac.compare_digest(explicit.lower(), expected.lower()), "manifest_expected_mismatch")
    return expected


class Snapshot:
    """Read and validate immutable bounded bytes once, then reuse for queries."""

    def __init__(self, path, *, expected_sha256=None):
        started = time.perf_counter_ns()
        self._map = b""
        self._file = None
        try:
            expected_sha256 = _published_digest(path, expected_sha256)
            self._file = _open_regular_local(path)
            size = os.fstat(self._file.fileno()).st_size
            require(HEADER_BYTES <= size <= MAX_BYTES, "file_size")
            before_map = time.perf_counter_ns()
            self._map = self._file.read(size + 1)
            require(len(self._map) == size, "file_size_changed")
            self._file.close()
            self._file = None
            after_map = time.perf_counter_ns()
            self.mmap_ms = (after_map - before_map) / 1e6
            if expected_sha256 is not None:
                require(isinstance(expected_sha256, str) and len(expected_sha256) == 64
                        and expected_sha256.isascii(), "invalid_expected_sha256")
                actual = hashlib.sha256(self._map).hexdigest()
                require(hmac.compare_digest(actual, expected_sha256.lower()), "external_sha256_mismatch")
            self._validate(size)
            self._text = lru_cache(maxsize=8192)(self._read_text)
            self._row = lru_cache(maxsize=4096)(self._unpack_asn)
            self._exchange_name = lru_cache(maxsize=2048)(self._read_ix)
            self._cloud_row = lru_cache(maxsize=4096)(self._read_cloud)
            now = time.perf_counter_ns()
            self.verify_ms = (now - after_map) / 1e6
            self.open_ms = (now - started) / 1e6
        except SnapshotError:
            self.close()
            raise
        except (OSError, ValueError, OverflowError, IndexError, struct.error) as exc:
            self.close()
            raise SnapshotError("snapshot_io_or_format", type(exc).__name__) from exc

    def _validate(self, size):
        buf = self._map
        magic, version, n, head, total, epoch, rib_epoch = HEADER.unpack_from(buf)
        require(magic == MAGIC and version == VERSION, "unsupported_format")
        require((n, head, total) == (len(SECTIONS), HEADER_BYTES, size), "header_layout")
        require(hmac.compare_digest(digest_zeroed(buf), buf[HASH_AT:HASH_AT + 32]), "sha256_mismatch")
        self.snapshot_time = _utc(epoch)
        self.snapshot_date = self.snapshot_time[:10]
        self.rib_time = _utc(rib_epoch) if rib_epoch else None
        self._sections: dict[str, tuple[int, int, int, int]] = {}
        following = head
        for i, name in enumerate(SECTIONS):
            offset, length, count, aux = DIRECTORY.unpack_from(buf, HASH_AT + 32 + i * DIRECTORY.size)
            require(offset == following and length <= size - offset, "section_bounds", name)
            if name not in ("v4", "v6", "cloud4", "cloud6"):
                require(aux == 0, "section_reserved", name)
                if name != "strings":
                    stride = {"asns": ASN.size, "cloud_records": CLOUD.size, "ix_names": IX.size}.get(name, 4)
                    require(length == count * stride, "section_count", name)
            self._sections[name] = (offset, length, count, aux)
            following += length
        require(following == size, "trailing_bytes")
        self._string_base, length, string_count, _ = self._sections["strings"]
        require(string_count <= 131_072, "string_count_limit")
        self._string_end = self._string_base + length
        pos = self._string_base
        ends = set()
        texts = set()
        role_offsets = set()
        while pos < self._string_end:
            end = buf.find(b"\0", pos, self._string_end)
            require(0 <= end - pos <= 256, "string_length")
            try:
                text = buf[pos:end].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SnapshotError("string_utf8") from exc
            if not (text.isascii() and (text.isprintable() or not text)):
                require(clean_string(text) == text, "string_normalization")
            else:
                require(text == " ".join(text.split()), "string_normalization")
            require(text not in texts, "string_duplicate")
            texts.add(text)
            if text in ROLES:
                role_offsets.add(pos - self._string_base)
            ends.add(pos - self._string_base)
            pos = end + 1
        require(0 in ends and buf[self._string_base] == 0 and len(ends) == string_count, "string_table")
        del texts
        enums = {}
        for key in ("rirs", "types", "cities"):
            offset, _, count, _ = self._sections[key]
            require(1 <= count <= (65536 if key == "cities" else 256), "enum_size", key)
            refs = struct.unpack_from(f"<{count}I", buf, offset)
            require(refs[0] == 0 and len(set(refs)) == count and all(v in ends for v in refs),
                    "enum_reference", key)
            enums[key] = refs
        self._rirs, self._types, self._cities = (enums[key] for key in ("rirs", "types", "cities"))
        self._asn_base, _, n_asns, _ = self._sections["asns"]
        self._presence, _, n_presence, _ = self._sections["presence"]
        last = at = 0
        for i in range(n_asns):
            row = ASN.unpack_from(buf, self._asn_base + i * ASN.size)
            asn, name, cc, rir, typ, start, nf, nx, nu, nc = row[:10]
            require(last < asn and public_asn(asn) and name in ends, "asn_record")
            require(cc == b"\0\0" or all(65 <= b <= 90 for b in cc), "country_code")
            require(rir < len(self._rirs) and typ < len(self._types), "asn_enum")
            require(start == at and nf + nx <= n_presence - at, "presence_range")
            for start_id, count in ((at, nf), (at + nf, nx)):
                ids = struct.unpack_from(f"<{count}I", buf, self._presence + 4 * start_id)
                require(all(a < b for a, b in zip((0,) + ids, ids)), "presence_order")
            at += nf + nx
            up = row[10:15]
            weights = row[15:20]
            city = row[20:25]
            limit = min(5, nu)
            require(len(set(up[:limit])) == limit and
                    all(1 <= ref <= n_asns and ref != i + 1 for ref in up[:limit]) and
                    all(weights[:limit]) and not any(up[limit:] + weights[limit:]), "upstream_reference")
            pairs = tuple(zip(weights[:limit], up[:limit]))
            require(all(w > v or (w == v and r < s) for (w, r), (v, s) in zip(pairs, pairs[1:])),
                    "upstream_order")
            limit = min(5, nc)
            require(len(set(city[:limit])) == limit and all(0 < c < len(self._cities) for c in city[:limit])
                    and not any(city[limit:]), "city_reference")
            last = asn
        require(at == n_presence, "presence_count")
        self._ix, _, self._ix_count, _ = self._sections["ix_names"]
        last = 0
        for i in range(self._ix_count):
            number, label = IX.unpack_from(buf, self._ix + i * IX.size)
            require(last < number and label in ends and label != 0, "exchange_name")
            last = number
        self._cloud, _, n_cloud, _ = self._sections["cloud_records"]
        last = -1
        for i in range(n_cloud):
            row = CLOUD.unpack_from(buf, self._cloud + i * CLOUD.size)
            require(row[0] > last and all(ref in ends for ref in row[1:]) and row[4] in role_offsets,
                    "cloud_record")
            last = row[0]
        self._bgp_groups = _Groups(self, "bgp", n_asns)
        self._cloud_groups = _Groups(self, "cloud", n_cloud)
        trees = {}
        for name, width, groups in (("v4", 32, self._bgp_groups), ("v6", 128, self._bgp_groups),
                                    ("cloud4", 32, self._cloud_groups), ("cloud6", 128, self._cloud_groups)):
            trees[name] = _Tree(buf, *self._sections[name], width, groups.rows + groups.count)
        self._bgp_trees = {4: trees["v4"], 6: trees["v6"]}
        self._cloud_trees = {4: trees["cloud4"], 6: trees["cloud6"]}
        self.stats = {
            "ipv4_prefixes": trees["v4"].prefixes, "ipv6_prefixes": trees["v6"].prefixes,
            "total_prefixes": trees["v4"].prefixes + trees["v6"].prefixes, "total_asns": n_asns,
            "ipv4_nodes": trees["v4"].nodes, "ipv6_nodes": trees["v6"].nodes,
            "cloud_ipv4_prefixes": trees["cloud4"].prefixes, "cloud_ipv6_prefixes": trees["cloud6"].prefixes,
            "cloud_prefixes": trees["cloud4"].prefixes + trees["cloud6"].prefixes, "cloud_records": n_cloud,
        }

    def _read_text(self, offset):
        start = self._string_base + offset
        end = self._map.find(b"\0", start, self._string_end)
        return self._map[start:end].decode("utf-8")

    def _read_ix(self, ix):
        lo, hi = 0, self._ix_count
        while lo < hi:
            mid = (lo + hi) >> 1
            value, off = IX.unpack_from(self._map, self._ix + mid * IX.size)
            if value == ix:
                return self._text(off)
            if value < ix:
                lo = mid + 1
            else:
                hi = mid
        return None

    def _unpack_asn(self, ref):
        return ASN.unpack_from(self._map, self._asn_base + (ref - 1) * ASN.size)

    def _read_cloud(self, ref):
        raw = CLOUD.unpack_from(self._map, self._cloud + (ref - 1) * CLOUD.size)
        return {"id": raw[0], **{key: self._text(off) or None for key, off in zip(CLOUD_FIELDS, raw[1:])}}

    def _number(self, ref):
        return U32.unpack_from(self._map, self._asn_base + (ref - 1) * ASN.size)[0]

    @staticmethod
    def _prefix(address, number, depth):
        width = address.max_prefixlen
        host_bits = width - depth
        masked = (number >> host_bits) << host_bits
        if width == 128 and masked >> 32 not in (0, 0xFFFF):
            text = socket.inet_ntop(socket.AF_INET6, masked.to_bytes(16, "big"))
        else:
            text = str(type(address)(masked))
        return f"{text}/{depth}"

    @staticmethod
    def _address(value):
        if not isinstance(value, (str, ipaddress.IPv4Address, ipaddress.IPv6Address)):
            raise ValueError("IP literal required")
        if isinstance(value, str):
            if "%" in value:
                raise ValueError("scoped address")
            value = value.strip()
            if ":" in value:
                try:
                    value = ipaddress.IPv6Address(socket.inet_pton(socket.AF_INET6, value))
                except OSError as exc:
                    raise ValueError("invalid IPv6 address") from exc
            else:
                value = ipaddress.IPv4Address(value)
        if getattr(value, "scope_id", None):
            raise ValueError("scoped address")
        return value

    def _match(self, value, trees, groups, cloud):
        require(bool(self._map), "snapshot_closed")
        address = self._address(value)
        number = int(address)
        hit = trees[address.version].probe(number)
        if not hit:
            return None
        refs = groups.expand(hit >> 8)
        if cloud:
            values = tuple(U32.unpack_from(self._map, self._cloud + (ref - 1) * CLOUD.size)[0] for ref in refs)
        else:
            values = tuple(self._number(ref) for ref in refs)
        return self._prefix(address, number, hit & 255), values

    def lpm(self, ip):
        return self._match(ip, self._bgp_trees, self._bgp_groups, False)

    def cloud_lpm(self, ip):
        return self._match(ip, self._cloud_trees, self._cloud_groups, True)

    def _presence_for(self, row, exchanges):
        start, facilities, ix = row[5:8]
        total = ix if exchanges else facilities
        if exchanges:
            start += facilities
        count = min(16, total)
        ids = list(struct.unpack_from(f"<{count}I", self._map, self._presence + 4 * start))
        presence = {"ids": ids, "count": count, "total_count": total, "truncated": count < total,
                    "state": "present" if total else "empty"}
        if exchanges:
            presence["names"] = {i: name for i in ids if (name := self._exchange_name(i))}
        return presence

    def _origin(self, row):
        up = row[10:10 + min(5, row[8])]
        counts = {self._number(ref): weight for ref, weight in zip(up, row[15:20])}
        return {"asn": row[0], "name": self._text(row[1]) or None,
                "country": row[2].decode("ascii") if row[2] != b"\0\0" else None,
                "rir": self._text(self._rirs[row[3]]) or None, "info_type": self._text(self._types[row[4]]) or None,
                "cities": [self._text(self._cities[i]) for i in row[20:25] if i], "cities_truncated": row[9] > 5,
                "facilities": self._presence_for(row, False), "exchanges": self._presence_for(row, True),
                "irr": None, "rpki": None,
                "upstream_transit": {"observed_upstream": list(counts), "peer_counts": counts,
                                     "upstream_truncated": row[8] > 5, "observed_at": self.rib_time,
                                     "uncertain_count": None}}


    def lookup(self, ip):
        require(bool(self._map), "snapshot_closed")
        try:
            address = self._address(ip)
        except ValueError:
            return {"_source_status": "failed", "_error_type": "invalid_input"}
        if not address.is_global or address.is_multicast or address.is_unspecified:
            return {"_source_status": "skipped", "_error_type": "ineligible_ip"}
        number = int(address)
        cloud_hit = self._cloud_trees[address.version].probe(number)
        matches = [dict(self._cloud_row(ref)) for ref in self._cloud_groups.expand(cloud_hit >> 8)] if cloud_hit else []
        cloud = _cloud_role_hint(matches)
        cloud["prefix"] = self._prefix(address, number, cloud_hit & 255) if cloud_hit else None
        bgp_hit = self._bgp_trees[address.version].probe(number)
        if not bgp_hit:
            result = {"_source_status": "no_record", "_error_type": "no_announcement", "cloud_product": cloud}
            return result
        refs = self._bgp_groups.expand(bgp_hit >> 8)
        rows = [self._row(ref) for ref in refs[:2]]
        upstream_refs = sorted({idx for row in rows for idx in row[10:15] if idx and idx not in refs})
        adjacent = []
        for ref in upstream_refs[:2]:
            row = self._row(ref)
            adjacent.append({"asn": row[0], "relation": "observed_adjacent_upstream",
                             "verification": "observed_not_verified", "facilities": self._presence_for(row, False),
                             "exchanges": self._presence_for(row, True)})
        result = {"source": SOURCE, "snapshot_date": self.snapshot_date, "classification": "observed_route",
                  "observed_at": None, "caveat": CAVEAT, "completeness": "partial",
                  "missing": ["irr:not_in_snapshot", "rpki:not_in_snapshot", "network_info:observed_at_unknown"],
                  "prefix": self._prefix(address, number, bgp_hit & 255),
                  "origin_asns": [self._number(ref) for ref in refs[:8]], "multiple_origins": len(refs) > 1,
                  "origins_truncated": len(refs) > 2, "origins": [self._origin(row) for row in rows],
                  "adjacent_presence": adjacent, "adjacent_omitted": max(0, len(upstream_refs) - 2)}
        output = {"network_topology": result, "cloud_product": cloud}
        return output

    def close(self):
        for name in ("_text", "_row", "_exchange_name", "_cloud_row"):
            cache = getattr(self, name, None)
            if cache is not None:
                cache.cache_clear()
        self._map = b""
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _cloud_role_hint(matches):
    """Return only a conservative prefix role; never infer a service operator."""
    roles = {row.get("role") for row in matches}
    role = next(iter(roles)) if len(roles) == 1 else None
    if role not in ROLES:
        role = "unknown"
    return {
        "role": role,
        "can_be_origin": role == "cloud_vm",
        "source": SOURCE,
    }


def configured_snapshot_path():
    """Resolve the user-selected path, never fetch or write a snapshot."""
    explicit = os.environ.get("FXAPK_BGP_SNAPSHOT", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    return Path.home() / ".fxapk" / "data" / "global_bgp_cloud.v1.bin"
