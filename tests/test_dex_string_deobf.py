"""Pure-stdlib static DEX string deobfuscation tests (unit + end-to-end APK/snapshot/pipeline).

Builds real, spec-compliant Dalvik DEX 035 binaries in pure Python covering:
1. StringFog ``decrypt(byte[], byte[])`` via ``invoke-static`` & ``invoke-static/range``
2. Single-arg ``decrypt(byte[])`` reading static ``KEY`` from ``encoded_array`` & ``<clinit>``
3. Base64 + cyclic XOR ``decrypt(String, String)`` via ``invoke-static`` & ``invoke-direct``
4. Inline constant ``byte[]`` XOR loops (``new-array`` + ``fill-array-data`` & ``aput-byte``)
5. End-to-end ``load_apk`` + ``build_snapshot`` + ``pipeline.run`` (<300ms) + malformed/budget limits
"""

from __future__ import annotations

import base64
import hashlib
import struct
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from fxapk.core.apk import load_apk
from fxapk.core.dex_string_deobf import DeobfBudget, deobfuscate_dex_bytes
from fxapk.core.models import AnalysisConfig
from fxapk.core.parser_worker import snapshot_from_dict, snapshot_to_dict
from fxapk.core.pipeline import run as run_pipeline
from fxapk.core.snapshot import build_snapshot


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _xor_bytes(plain: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))


def _pad4(buf: bytearray) -> None:
    while len(buf) & 3:
        buf.append(0)


@dataclass
class _MethodSpec:
    cls_desc: str
    name: str
    params: tuple[str, ...]
    ret: str
    access: int
    registers: int
    ins: int
    outs: int
    words: list[int] = field(default_factory=list)
    is_direct: bool = True


@dataclass
class _ClassSpec:
    desc: str
    static_fields: list[tuple[str, str, int, Any]] = field(default_factory=list)
    methods: list[_MethodSpec] = field(default_factory=list)


class _MiniDexBuilder:
    """Minimal spec-compliant DEX 035 binary builder accepted by both _DexView and androguard."""

    def __init__(self) -> None:
        self._strings: set[str] = {"Ljava/lang/Object;"}
        self._types: set[str] = {"Ljava/lang/Object;"}
        self._protos: set[tuple[str, tuple[str, ...]]] = set()
        self._fields: set[tuple[str, str, str]] = set()
        self._methods: set[tuple[str, str, tuple[str, ...], str]] = set()
        self._classes: list[_ClassSpec] = []

    def add_string(self, s: str) -> None:
        self._strings.add(s)

    def add_type(self, desc: str) -> None:
        self._strings.add(desc)
        self._types.add(desc)

    def _shorty(self, ret: str, params: tuple[str, ...]) -> str:
        def _ch(d: str) -> str:
            return "L" if d.startswith(("L", "[")) else d[0]

        return _ch(ret) + "".join(_ch(p) for p in params)

    def add_proto(self, params: tuple[str, ...], ret: str) -> None:
        self.add_type(ret)
        for p in params:
            self.add_type(p)
        self.add_string(self._shorty(ret, params))
        self._protos.add((ret, params))

    def add_field(self, cls_desc: str, name: str, type_desc: str) -> None:
        self.add_type(cls_desc)
        self.add_type(type_desc)
        self.add_string(name)
        self._fields.add((cls_desc, name, type_desc))

    def add_method_ref(self, cls_desc: str, name: str, params: tuple[str, ...], ret: str) -> None:
        self.add_type(cls_desc)
        self.add_string(name)
        self.add_proto(params, ret)
        self._methods.add((cls_desc, name, params, ret))

    def add_class(self, cls: _ClassSpec) -> None:
        self.add_type(cls.desc)
        for fname, ftype, _acc, val in cls.static_fields:
            self.add_field(cls.desc, fname, ftype)
            if isinstance(val, str):
                self.add_string(val)
        for m in cls.methods:
            self.add_method_ref(m.cls_desc, m.name, m.params, m.ret)
        self._classes.append(cls)

    def finalize_indices(self) -> tuple[
        dict[str, int], dict[str, int], dict[tuple[str, tuple[str, ...]], int],
        dict[tuple[str, str, str], int], dict[tuple[str, str, tuple[str, ...], str], int],
    ]:
        s_list = sorted(self._strings, key=lambda x: x.encode("utf-8"))
        s_idx = {s: i for i, s in enumerate(s_list)}
        t_list = sorted(self._types, key=lambda t: s_idx[t])
        t_idx = {t: i for i, t in enumerate(t_list)}
        p_list = sorted(self._protos, key=lambda pr: (t_idx[pr[0]], tuple(t_idx[p] for p in pr[1])))
        p_idx = {pr: i for i, pr in enumerate(p_list)}
        f_list = sorted(self._fields, key=lambda f: (t_idx[f[0]], s_idx[f[1]], t_idx[f[2]]))
        f_idx = {f: i for i, f in enumerate(f_list)}
        m_list = sorted(self._methods, key=lambda m: (t_idx[m[0]], s_idx[m[1]], p_idx[(m[3], m[2])]))
        m_idx = {m: i for i, m in enumerate(m_list)}
        return s_idx, t_idx, p_idx, f_idx, m_idx

    def _encode_value(self, val: Any, s_idx: dict[str, int]) -> bytes:
        if isinstance(val, str):
            idx = s_idx[val]
            raw = idx.to_bytes(max(1, (idx.bit_length() + 7) // 8), "little")
            return bytes([((len(raw) - 1) << 5) | 0x17]) + raw
        if isinstance(val, (bytes, bytearray)):
            body = bytearray([0x1C])
            body.extend(_uleb128(len(val)))
            for b in val:
                body.append(0x00)
                body.append(b & 0xFF)
            return bytes(body)
        if type(val) is int:
            return bytes([0x00, val & 0xFF])
        return b"\x1e"

    def build(self) -> bytes:
        s_idx, t_idx, p_idx, f_idx, m_idx = self.finalize_indices()
        s_list = [k for k, _ in sorted(s_idx.items(), key=lambda kv: kv[1])]
        t_list = [k for k, _ in sorted(t_idx.items(), key=lambda kv: kv[1])]
        p_list = [k for k, _ in sorted(p_idx.items(), key=lambda kv: kv[1])]
        f_list = [k for k, _ in sorted(f_idx.items(), key=lambda kv: kv[1])]
        m_list = [k for k, _ in sorted(m_idx.items(), key=lambda kv: kv[1])]

        header_size = 0x70
        str_off = header_size
        type_off = str_off + len(s_list) * 4
        proto_off = type_off + len(t_list) * 4
        field_off = proto_off + len(p_list) * 12
        method_off = field_off + len(f_list) * 8
        class_off = method_off + len(m_list) * 8
        data_off = class_off + len(self._classes) * 32

        data = bytearray()
        map_entries: list[tuple[int, int, int]] = [(0x0000, 1, 0)]
        if s_list:
            map_entries.append((0x0001, len(s_list), str_off))
        if t_list:
            map_entries.append((0x0002, len(t_list), type_off))
        if p_list:
            map_entries.append((0x0003, len(p_list), proto_off))
        if f_list:
            map_entries.append((0x0004, len(f_list), field_off))
        if m_list:
            map_entries.append((0x0005, len(m_list), method_off))
        if self._classes:
            map_entries.append((0x0006, len(self._classes), class_off))

        # 1) type_lists
        type_list_offs: dict[tuple[str, ...], int] = {}
        tl_start = data_off + len(data)
        tl_count = 0
        for _ret, params in p_list:
            if params and params not in type_list_offs:
                _pad4(data)
                if tl_count == 0:
                    tl_start = data_off + len(data)
                type_list_offs[params] = data_off + len(data)
                data.extend(struct.pack("<I", len(params)))
                for p in params:
                    data.extend(struct.pack("<H", t_idx[p]))
                _pad4(data)
                tl_count += 1
        if tl_count:
            map_entries.append((0x1001, tl_count, tl_start))

        # 2) string_data_items
        sd_start = data_off + len(data)
        str_data_offs: list[int] = []
        for s in s_list:
            str_data_offs.append(data_off + len(data))
            raw = s.encode("utf-8")
            data.extend(_uleb128(len(s)))
            data.extend(raw)
            data.append(0)
        if s_list:
            map_entries.append((0x2002, len(s_list), sd_start))

        # 3) code_items
        _pad4(data)
        code_offs: dict[int, int] = {}
        code_start = data_off + len(data)
        code_cnt = 0
        for cls in self._classes:
            for m in cls.methods:
                _pad4(data)
                if code_cnt == 0:
                    code_start = data_off + len(data)
                mid = m_idx[(m.cls_desc, m.name, m.params, m.ret)]
                code_offs[mid] = data_off + len(data)
                data.extend(struct.pack("<HHHHII", m.registers, m.ins, m.outs, 0, 0, len(m.words)))
                for w in m.words:
                    data.extend(struct.pack("<H", w & 0xFFFF))
                _pad4(data)
                code_cnt += 1
        if code_cnt:
            map_entries.append((0x2001, code_cnt, code_start))

        # 4) encoded_array_items (static_values)
        sval_offs: dict[str, int] = {}
        sv_start = data_off + len(data)
        sv_cnt = 0
        for cls in self._classes:
            sfields_sorted = sorted(
                cls.static_fields, key=lambda sf: f_idx[(cls.desc, sf[0], sf[1])]
            )
            vals = [sf[3] for sf in sfields_sorted if sf[3] is not None]
            if vals:
                if sv_cnt == 0:
                    sv_start = data_off + len(data)
                sval_offs[cls.desc] = data_off + len(data)
                data.extend(_uleb128(len(vals)))
                for val in vals:
                    data.extend(self._encode_value(val, s_idx))
                sv_cnt += 1
        if sv_cnt:
            map_entries.append((0x2005, sv_cnt, sv_start))

        # 5) class_data_items
        cdata_offs: dict[str, int] = {}
        cd_start = data_off + len(data)
        cd_cnt = 0
        for cls in self._classes:
            if cd_cnt == 0:
                cd_start = data_off + len(data)
            cdata_offs[cls.desc] = data_off + len(data)
            sfields = sorted(cls.static_fields, key=lambda sf: f_idx[(cls.desc, sf[0], sf[1])])
            dmethods = sorted(
                [m for m in cls.methods if m.is_direct],
                key=lambda m: m_idx[(m.cls_desc, m.name, m.params, m.ret)],
            )
            vmethods = sorted(
                [m for m in cls.methods if not m.is_direct],
                key=lambda m: m_idx[(m.cls_desc, m.name, m.params, m.ret)],
            )
            data.extend(_uleb128(len(sfields)))
            data.extend(_uleb128(0))
            data.extend(_uleb128(len(dmethods)))
            data.extend(_uleb128(len(vmethods)))
            prev = 0
            for fname, ftype, acc, _val in sfields:
                fid = f_idx[(cls.desc, fname, ftype)]
                data.extend(_uleb128(fid - prev))
                data.extend(_uleb128(acc))
                prev = fid
            for group in (dmethods, vmethods):
                prev = 0
                for m in group:
                    mid = m_idx[(m.cls_desc, m.name, m.params, m.ret)]
                    data.extend(_uleb128(mid - prev))
                    data.extend(_uleb128(m.access))
                    data.extend(_uleb128(code_offs[mid]))
                    prev = mid
            cd_cnt += 1
        if cd_cnt:
            map_entries.append((0x2000, cd_cnt, cd_start))

        # 6) map_list
        _pad4(data)
        map_off = data_off + len(data)
        map_entries.append((0x1000, 1, map_off))
        data.extend(struct.pack("<I", len(map_entries)))
        for mtype, msize, moff in map_entries:
            data.extend(struct.pack("<HHII", mtype, 0, msize, moff))

        # Assemble tables
        tables = bytearray()
        for off in str_data_offs:
            tables.extend(struct.pack("<I", off))
        for td in t_list:
            tables.extend(struct.pack("<I", s_idx[td]))
        for ret, params in p_list:
            sh = self._shorty(ret, params)
            tables.extend(struct.pack("<III", s_idx[sh], t_idx[ret], type_list_offs.get(params, 0)))
        for cdesc, fname, ftype in f_list:
            tables.extend(struct.pack("<HHI", t_idx[cdesc], t_idx[ftype], s_idx[fname]))
        for cdesc, mname, params, ret in m_list:
            tables.extend(struct.pack("<HHI", t_idx[cdesc], p_idx[(ret, params)], s_idx[mname]))
        obj_tidx = t_idx["Ljava/lang/Object;"]
        for cls in self._classes:
            tables.extend(struct.pack(
                "<8I",
                t_idx[cls.desc], 0x0001, obj_tidx, 0, 0xFFFFFFFF, 0,
                cdata_offs[cls.desc], sval_offs.get(cls.desc, 0),
            ))

        file_size = header_size + len(tables) + len(data)
        header = bytearray(header_size)
        header[0:8] = b"dex\n035\x00"
        struct.pack_into(
            "<20I", header, 32,
            file_size, header_size, 0x12345678, 0, 0, map_off,
            len(s_list), str_off if s_list else 0,
            len(t_list), type_off if t_list else 0,
            len(p_list), proto_off if p_list else 0,
            len(f_list), field_off if f_list else 0,
            len(m_list), method_off if m_list else 0,
            len(self._classes), class_off if self._classes else 0,
            len(data), data_off,
        )
        full = bytearray(header) + tables + data
        full[12:32] = hashlib.sha1(bytes(full[32:])).digest()
        struct.pack_into("<I", full, 8, zlib.adler32(bytes(full[12:])) & 0xFFFFFFFF)
        return bytes(full)


def _fill_array_words(payload: bytes) -> list[int]:
    words = [0x0300, 1, len(payload) & 0xFFFF, (len(payload) >> 16) & 0xFFFF]
    padded = payload + (b"\x00" if len(payload) & 1 else b"")
    for i in range(0, len(padded), 2):
        words.append(padded[i] | (padded[i + 1] << 8))
    return words


def _op_const4(reg: int, val: int) -> int:
    return 0x12 | ((reg & 0xF) << 8) | ((val & 0xF) << 12)


def _op_const16(reg: int, val: int) -> list[int]:
    return [0x13 | ((reg & 0xFF) << 8), val & 0xFFFF]


def _op_const_string(reg: int, str_idx: int) -> list[int]:
    return [0x1A | ((reg & 0xFF) << 8), str_idx & 0xFFFF]


def _op_new_array(dst: int, len_reg: int, type_idx: int) -> list[int]:
    return [0x23 | ((dst & 0xF) << 8) | ((len_reg & 0xF) << 12), type_idx & 0xFFFF]


def _op_fill_array_data(reg: int, rel_offset: int) -> list[int]:
    u = rel_offset & 0xFFFFFFFF
    return [0x26 | ((reg & 0xFF) << 8), u & 0xFFFF, (u >> 16) & 0xFFFF]


def _op_sget_object(reg: int, field_idx: int) -> list[int]:
    return [0x62 | ((reg & 0xFF) << 8), field_idx & 0xFFFF]


def _op_sput_object(reg: int, field_idx: int) -> list[int]:
    return [0x69 | ((reg & 0xFF) << 8), field_idx & 0xFFFF]


def _op_invoke_static(mid: int, regs: list[int]) -> list[int]:
    cnt = len(regs)
    padded = (regs + [0, 0, 0, 0, 0])[:5]
    w0 = 0x71 | ((padded[4] & 0xF) << 8) | ((cnt & 0xF) << 12)
    w2 = (padded[0] & 0xF) | ((padded[1] & 0xF) << 4) | ((padded[2] & 0xF) << 8) | ((padded[3] & 0xF) << 12)
    return [w0, mid & 0xFFFF, w2]


def _op_invoke_static_range(mid: int, start_reg: int, count: int) -> list[int]:
    return [0x77 | ((count & 0xFF) << 8), mid & 0xFFFF, start_reg & 0xFFFF]


def _op_invoke_direct(mid: int, regs: list[int]) -> list[int]:
    cnt = len(regs)
    padded = (regs + [0, 0, 0, 0, 0])[:5]
    w0 = 0x70 | ((padded[4] & 0xF) << 8) | ((cnt & 0xF) << 12)
    w2 = (padded[0] & 0xF) | ((padded[1] & 0xF) << 4) | ((padded[2] & 0xF) << 8) | ((padded[3] & 0xF) << 12)
    return [w0, mid & 0xFFFF, w2]


def _build_all_patterns_dex() -> tuple[bytes, dict[str, str]]:
    """Build one real valid DEX 035 containing all 4 obfuscation patterns."""
    # RFC 2606/5737 synthetic values only (zero leak-scan findings).
    secret_url_sf = "https://c2.alpha.example/api/v1/bootstrap"
    secret_url_static = "https://cfg.beta.test/config/keys.json"
    secret_url_clinit = "https://telemetry.gamma.example/upload"
    secret_b64_url = "https://panel.delta.test/v2/auth"
    secret_inline_url = "https://gateway.epsilon.example/ws"
    secret_cloud_cred = "LTAI" + "5t" + "ExampleTestKey000012"

    key_sf = b"FogKey42"
    key_static_arr = b"StatKey9"
    key_clinit_str = "ClinitK7"
    key_b64 = "B64XorK3"
    key_inline = 0x5A

    enc_sf = _xor_bytes(secret_url_sf.encode("utf-8"), key_sf)
    enc_cred = _xor_bytes(secret_cloud_cred.encode("utf-8"), key_sf)
    enc_static = _xor_bytes(secret_url_static.encode("utf-8"), key_static_arr)
    enc_clinit = _xor_bytes(secret_url_clinit.encode("utf-8"), key_clinit_str.encode("utf-8"))
    enc_b64 = base64.b64encode(_xor_bytes(secret_b64_url.encode("utf-8"), key_b64.encode("utf-8"))).decode("ascii")
    enc_inline = _xor_bytes(secret_inline_url.encode("utf-8"), bytes([key_inline]))

    b = _MiniDexBuilder()
    fog_cls = "Lcom/example/obf/StringFog;"
    app_cls = "Lcom/example/obf/AppConfig;"
    b64_cls = "Landroid/util/Base64;"

    b.add_type("[B")
    b.add_type("Ljava/lang/String;")
    b.add_type("I")
    b.add_string(enc_b64)
    b.add_string(key_b64)
    b.add_string(key_clinit_str)
    b.add_method_ref(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")

    # Pre-register classes/fields/methods to compute stable sorted indices.
    fog_spec = _ClassSpec(
        desc=fog_cls,
        static_fields=[
            ("KEY_ARR", "[B", 0x0019, key_static_arr),
            ("KEY_CLINIT", "Ljava/lang/String;", 0x0009, None),
        ],
        methods=[
            _MethodSpec(fog_cls, "<clinit>", (), "V", 0x10008, 2, 0, 0),
            _MethodSpec(fog_cls, "decrypt", ("[B", "[B"), "Ljava/lang/String;", 0x0009, 5, 2, 0),
            _MethodSpec(fog_cls, "decryptStatic", ("[B",), "Ljava/lang/String;", 0x0009, 5, 1, 0),
            _MethodSpec(fog_cls, "decryptClinit", ("[B",), "Ljava/lang/String;", 0x0009, 5, 1, 0),
            _MethodSpec(fog_cls, "decryptB64", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0009, 5, 2, 2),
        ],
    )
    app_spec = _ClassSpec(
        desc=app_cls,
        methods=[
            _MethodSpec(app_cls, "loadEndpoints", (), "V", 0x0009, 8, 0, 4),
            _MethodSpec(app_cls, "inlineDecode", (), "V", 0x0009, 6, 0, 0),
        ],
    )
    b.add_class(fog_spec)
    b.add_class(app_spec)

    s_idx, t_idx, _p_idx, f_idx, m_idx = b.finalize_indices()
    byte_arr_tidx = t_idx["[B"]
    f_key_arr = f_idx[(fog_cls, "KEY_ARR", "[B")]
    f_key_clinit = f_idx[(fog_cls, "KEY_CLINIT", "Ljava/lang/String;")]
    m_b64_decode = m_idx[(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")]
    m_dec_bb = m_idx[(fog_cls, "decrypt", ("[B", "[B"), "Ljava/lang/String;")]
    m_dec_static = m_idx[(fog_cls, "decryptStatic", ("[B",), "Ljava/lang/String;")]
    m_dec_clinit = m_idx[(fog_cls, "decryptClinit", ("[B",), "Ljava/lang/String;")]
    m_dec_b64 = m_idx[(fog_cls, "decryptB64", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]

    # <clinit>: KEY_CLINIT = "ClinitK7"
    fog_spec.methods[0].words = [
        *_op_const_string(0, s_idx[key_clinit_str]),
        *_op_sput_object(0, f_key_clinit),
        0x000E,  # return-void
    ]
    # decrypt(byte[], byte[]) -> String: aget-byte + xor-int + int-to-byte + aput-byte + return-object
    fog_spec.methods[1].words = [
        0x0048, 0x0203,  # aget-byte v0, v3, v2
        0x0148, 0x0204,  # aget-byte v1, v4, v2
        0x0097, 0x0100,  # xor-int v0, v0, v1
        0x008D,          # int-to-byte v0, v0
        0x004F, 0x0203,  # aput-byte v0, v3, v2
        0x0011,          # return-object v0
    ]
    # decryptStatic(byte[]) -> String: sget-object KEY_ARR + aget-byte + xor-int + aput-byte
    fog_spec.methods[2].words = [
        *_op_sget_object(1, f_key_arr),
        0x0048, 0x0204,  # aget-byte v0, v4, v2
        0x0348, 0x0201,  # aget-byte v3, v1, v2
        0x0097, 0x0300,  # xor-int v0, v0, v3
        0x004F, 0x0204,  # aput-byte v0, v4, v2
        0x0011,
    ]
    # decryptClinit(byte[]) -> String: sget-object KEY_CLINIT + aget-byte + xor-int + aput-byte
    fog_spec.methods[3].words = [
        *_op_sget_object(1, f_key_clinit),
        0x0048, 0x0204,
        0x0348, 0x0201,
        0x0097, 0x0300,
        0x004F, 0x0204,
        0x0011,
    ]
    # decryptB64(String, String) -> String: Base64.decode + xor-int
    fog_spec.methods[4].words = [
        _op_const4(0, 0),
        *_op_invoke_static(m_b64_decode, [3, 0]),
        0x000C,          # move-result-object v0
        0x0148, 0x0200,  # aget-byte v1, v0, v2
        0x0197, 0x0201,  # xor-int v1, v1, v2
        0x014F, 0x0200,  # aput-byte v1, v0, v2
        0x0011,
    ]

    # AppConfig.loadEndpoints(): invokes all 4 decryptor methods with real fill-array-data payloads
    body: list[int] = []
    patches: list[tuple[int, int, bytes]] = []  # (fill_pc, reg, payload)

    def _emit_array(reg: int, payload: bytes) -> None:
        body.extend(_op_const16(7, len(payload)))
        body.extend(_op_new_array(reg, 7, byte_arr_tidx))
        fill_pc = len(body)
        body.extend(_op_fill_array_data(reg, 0))
        patches.append((fill_pc, reg, payload))

    # 1) StringFog decrypt(byte[], byte[]) via invoke-static
    _emit_array(0, enc_sf)
    _emit_array(1, key_sf)
    body.extend(_op_invoke_static(m_dec_bb, [0, 1]))
    # 2) StringFog decrypt(byte[], byte[]) via invoke-static/range (cloud cred)
    _emit_array(2, enc_cred)
    _emit_array(3, key_sf)
    body.extend(_op_invoke_static_range(m_dec_bb, 2, 2))
    # 3) decryptStatic(byte[]) using static_values encoded_array KEY_ARR
    _emit_array(0, enc_static)
    body.extend(_op_invoke_static(m_dec_static, [0]))
    # 4) decryptClinit(byte[]) using <clinit> sput-object KEY_CLINIT
    _emit_array(0, enc_clinit)
    body.extend(_op_invoke_static(m_dec_clinit, [0]))
    # 5) decryptB64(String, String)
    body.extend(_op_const_string(0, s_idx[enc_b64]))
    body.extend(_op_const_string(1, s_idx[key_b64]))
    body.extend(_op_invoke_static(m_dec_b64, [0, 1]))
    body.append(0x000E)  # return-void
    for fill_pc, reg, payload in patches:
        if len(body) & 1:
            body.append(0x0000)  # nop align payload
        target_pc = len(body)
        rel = target_pc - fill_pc
        body[fill_pc : fill_pc + 3] = _op_fill_array_data(reg, rel)
        body.extend(_fill_array_words(payload))
    app_spec.methods[0].words = body

    # AppConfig.inlineDecode(): inline new-array + fill-array-data + backward-branch XOR loop
    ibody: list[int] = []
    ibody.extend(_op_const16(1, len(enc_inline)))
    ibody.extend(_op_new_array(0, 1, byte_arr_tidx))
    ifill_pc = len(ibody)
    ibody.extend(_op_fill_array_data(0, 0))
    ibody.append(_op_const4(2, 0))
    iloop_pc = len(ibody)
    ibody.extend([0x0348, 0x0200])            # aget-byte v3, v0, v2
    ibody.extend([0x03DF, (key_inline << 8) | 0x03])  # xor-int/lit8 v3, v3, #0x5a
    ibody.append(0x338D)                      # int-to-byte v3, v3
    ibody.extend([0x034F, 0x0200])            # aput-byte v3, v0, v2
    ibody.extend([0x02D8, (1 << 8) | 0x02])   # add-int/lit8 v2, v2, #1
    ibr_pc = len(ibody)
    ibody.extend([0x1234, (iloop_pc - ibr_pc) & 0xFFFF])  # if-lt v2, v1, :loop
    ibody.append(0x000E)
    if len(ibody) & 1:
        ibody.append(0x0000)
    itarget = len(ibody)
    ibody[ifill_pc : ifill_pc + 3] = _op_fill_array_data(0, itarget - ifill_pc)
    ibody.extend(_fill_array_words(enc_inline))
    app_spec.methods[1].words = ibody

    return b.build(), {
        "sf_url": secret_url_sf,
        "cred": secret_cloud_cred,
        "static_url": secret_url_static,
        "clinit_url": secret_url_clinit,
        "b64_url": secret_b64_url,
        "inline_url": secret_inline_url,
    }


def _minimal_axml(package: str) -> bytes:
    """Build a valid minimal binary AndroidManifest.xml with package name."""
    from tests.test_axml_stream import AXML_NO_INDEX, _build_string_pool, _end_elem, _start_elem, _wrap_axml

    sp = _build_string_pool(["manifest", "package", package])
    return _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))


@pytest.mark.wallclock
def test_deobfuscate_all_four_patterns_and_exact_record_schema() -> None:
    dex_bytes, expected = _build_all_patterns_dex()
    t0 = time.monotonic()
    records, stats = deobfuscate_dex_bytes(dex_bytes, dex_name="classes.dex")
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    assert elapsed_ms < 250.0
    values = {r.value for r in records}
    for label, secret in expected.items():
        assert secret in values, f"missing recovered {label}: {secret}"
        # Confirm none of the plaintext strings exist literally inside the raw DEX!
        assert secret.encode("utf-8") not in dex_bytes

    assert stats["recovered_count"] == len(records)
    assert stats["budget_exhausted"] is False

    # Verify exact DexStringRecord schema (compatible with parser_worker.py:403)
    for rec in records:
        assert rec.provenance["kind"] == "dex_static_deobf"
        assert rec.provenance["extractor"] == "dex-string-deobf-v1"
        assert rec.provenance["dex_name"] == "classes.dex"
        assert rec.provenance["deobf_kind"] in {
            "stringfog_xor", "static_key_xor", "base64_xor", "inline_xor",
        }
        assert set(rec.locator) == {
            "class_descriptor", "method_name", "method_proto", "method_idx", "code_offset", "offset_unit",
        }
        assert isinstance(rec.locator["method_idx"], int) and rec.locator["method_idx"] >= 0
        assert isinstance(rec.locator["method_proto"], str) and rec.locator["method_proto"].startswith("(")
        assert rec.locator["offset_unit"] == "dex-code-units"
        assert isinstance(rec.locator["code_offset"], int) and rec.locator["code_offset"] >= 0


def test_aput_byte_inline_xor_and_invoke_direct_instance_helper() -> None:
    """Verify aput-byte constant array init + inline XOR and invoke-direct non-static helper."""
    plain_inline = "https://aput.example/api"
    plain_direct = "https://direct.test/v1"
    key_byte = 0x33
    key_dir = "DirKey9"
    enc_inline = _xor_bytes(plain_inline.encode("utf-8"), bytes([key_byte]))
    enc_dir_b64 = base64.b64encode(_xor_bytes(plain_direct.encode("utf-8"), key_dir.encode("utf-8"))).decode("ascii")

    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/DirectHelper;"
    b64_cls = "Landroid/util/Base64;"
    b.add_type("[B")
    b.add_type("Ljava/lang/String;")
    b.add_type("I")
    b.add_string(enc_dir_b64)
    b.add_string(key_dir)
    b.add_method_ref(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")

    spec = _ClassSpec(
        desc=cls,
        methods=[
            _MethodSpec(cls, "dec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", 0x0002, 5, 3, 2),
            _MethodSpec(cls, "run", (), "V", 0x0001, 6, 1, 3, is_direct=False),
        ],
    )
    b.add_class(spec)
    s_idx, t_idx, _p_idx, _f_idx, m_idx = b.finalize_indices()
    m_b64 = m_idx[(b64_cls, "decode", ("Ljava/lang/String;", "I"), "[B")]
    m_dec = m_idx[(cls, "dec", ("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")]

    spec.methods[0].words = [
        _op_const4(0, 0),
        *_op_invoke_static(m_b64, [3, 0]),
        0x000C,
        0x0148, 0x0200,
        0x0197, 0x0201,
        0x014F, 0x0200,
        0x0011,
    ]
    # run(): build enc_inline via aput-byte constants, XOR with 0x33, and call invoke-direct {v5, v3, v4}
    rwords: list[int] = []
    rwords.extend(_op_const16(1, len(enc_inline)))
    rwords.extend(_op_new_array(0, 1, t_idx["[B"]))
    for i, bv in enumerate(enc_inline):
        rwords.extend(_op_const16(2, i))
        rwords.extend(_op_const16(3, bv))
        rwords.extend([0x034F, (2 << 8) | 0])  # aput-byte v3, v0, v2
    rwords.append(_op_const4(2, 0))
    rloop_pc = len(rwords)
    rwords.extend([0x0348, (2 << 8) | 0])      # aget-byte v3, v0, v2
    rwords.extend([0x03DF, (key_byte << 8) | 3])  # xor-int/lit8 v3, v3, #0x33
    rwords.extend([0x034F, (2 << 8) | 0])      # aput-byte v3, v0, v2
    rwords.extend([0x02D8, (1 << 8) | 2])      # add-int/lit8 v2, v2, #1
    rbr_pc = len(rwords)
    rwords.extend([0x1234, (rloop_pc - rbr_pc) & 0xFFFF])  # if-lt v2, v1, :loop
    rwords.extend(_op_const_string(3, s_idx[enc_dir_b64]))
    rwords.extend(_op_const_string(4, s_idx[key_dir]))
    rwords.extend(_op_invoke_direct(m_dec, [5, 3, 4]))  # v5 = this, v3 = cipher, v4 = key
    rwords.append(0x000E)
    spec.methods[1].words = rwords

    records, _stats = deobfuscate_dex_bytes(b.build())
    vals = {r.value for r in records}
    assert plain_inline in vals
    assert plain_direct in vals


@pytest.mark.wallclock
def test_end_to_end_load_apk_snapshot_ipc_and_pipeline(tmp_path: Path) -> None:
    """End-to-end: load_apk + build_snapshot + snapshot_to/from_dict + pipeline.run < 300ms for deobf."""
    dex_bytes, expected = _build_all_patterns_dex()
    apk_path = tmp_path / "obf_synthetic.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.synthetic.obf"))
        zf.writestr("classes.dex", dex_bytes)

    cfg = AnalysisConfig(online=False)
    ctx = load_apk(str(apk_path), cfg)
    try:
        all_strings = set(ctx.dex_strings())
        for secret in expected.values():
            assert secret in all_strings

        # Check dex_decode_report summary keys (no new top-level report.meta keys!)
        assert ctx.dex_decode_report["deobf_recovered_count"] >= len(expected)
        assert ctx.dex_decode_report["deobf_elapsed_ms"] < 300.0
        assert ctx.dex_decode_report["deobf_budget_exhausted"] is False

        # Verify parser_worker IPC serialization/deserialization accepts every deobf DexStringRecord
        from fxapk.core.parser_limits import ParserLimits

        snap = build_snapshot(ctx)
        payload = snapshot_to_dict(snap)
        payload["parser_limits"] = ParserLimits(
            timeout_sec=30, memory_bytes=256 * 1024 * 1024,
        ).to_dict()
        payload["declared_sizes"] = dict(snap.declared_sizes or {})
        payload["hiddenapi_relaxation"] = dict(snap.hiddenapi_relaxation or {})
        restored = snapshot_from_dict(payload)
        restored_strings = set(restored.dex_strings())
        for secret in expected.values():
            assert secret in restored_strings

        # Verify full static pipeline extracts obfuscated URLs/endpoints and cloud credentials
        report = run_pipeline(snap, cfg)
    finally:
        ctx.release_heavy_state()

    ep_vals = {ep.value for ep in report.endpoints}
    assert "c2.alpha.example" in ep_vals
    assert "cfg.beta.test" in ep_vals
    assert "telemetry.gamma.example" in ep_vals
    assert "panel.delta.test" in ep_vals
    assert "gateway.epsilon.example" in ep_vals

    # Cloud credential recovered into leads or findings
    lead_vals = {str(getattr(ld, "value", "")) for ld in report.leads}
    assert any(expected["cred"] in v for v in lead_vals)

    # Visibility sits inside existing meta["dex_decode_visibility"]
    vis = report.meta.get("dex_decode_visibility")
    assert isinstance(vis, dict)
    assert vis["deobf_recovered_count"] >= len(expected)


def test_malformed_dex_and_budget_limits_fail_safely() -> None:
    # Truncated / bad magic / bogus offsets / huge counts / invalid ULEB128
    samples = [
        b"",
        b"not a dex",
        b"dex\n035\x00" + b"\x00" * 16,
        b"dex\n999\x00" + b"\x00" * 120,
        b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<3I", 200, 0x70, 0x78563412) + b"\x00" * 156,
        b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<3I", 112, 0x70, 0x12345678)
        + b"\x00" * 12 + struct.pack("<12I", 999999, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) + b"\x00" * 8,
    ]
    for raw in samples:
        recs, stats = deobfuscate_dex_bytes(raw)
        assert recs == ()
        assert stats["recovered_count"] == 0

    # Expired wall-clock deadline stops immediately and sets budget_exhausted=True
    dex_bytes, _ = _build_all_patterns_dex()
    expired = DeobfBudget(deadline=time.monotonic() - 1.0)
    recs, stats = deobfuscate_dex_bytes(dex_bytes, budget=expired)
    assert recs == ()
    assert stats["budget_exhausted"] is True

    # Max recovered cap stops cleanly
    capped = DeobfBudget(max_recovered=2)
    recs2, stats2 = deobfuscate_dex_bytes(dex_bytes, budget=capped)
    assert len(recs2) == 2
    assert stats2["budget_exhausted"] is True

    # Max methods cap stops cleanly
    method_cap = DeobfBudget(max_methods=1)
    _recs3, stats3 = deobfuscate_dex_bytes(dex_bytes, budget=method_cap)
    assert stats3["budget_exhausted"] is True


def test_filter_rejects_binary_garbage_and_null_bytes() -> None:
    """Wrong XOR key producing binary gibberish or NUL bytes must emit zero records."""
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/Noise;"
    b.add_type("[B")
    spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "junk", (), "V", 0x0009, 4, 0, 0)])
    b.add_class(spec)
    _s, t_idx, _p, _f, _m = b.finalize_indices()

    junk = bytes([0x00, 0x01, 0xFF, 0xFE, 0x80, 0x07, 0x02, 0x03])
    w: list[int] = []
    w.extend(_op_const16(1, len(junk)))
    w.extend(_op_new_array(0, 1, t_idx["[B"]))
    fpc = len(w)
    w.extend(_op_fill_array_data(0, 0))
    w.append(_op_const4(2, 0))
    jloop_pc = len(w)
    w.extend([0x0348, 0x0200])
    w.extend([0x03DF, (0x01 << 8) | 3])
    w.extend([0x034F, 0x0200])
    w.extend([0x02D8, (1 << 8) | 2])
    jbr_pc = len(w)
    w.extend([0x1234, (jloop_pc - jbr_pc) & 0xFFFF])
    w.append(0x000E)
    if len(w) & 1:
        w.append(0x0000)
    tgt = len(w)
    w[fpc : fpc + 3] = _op_fill_array_data(0, tgt - fpc)
    w.extend(_fill_array_words(junk))
    spec.methods[0].words = w

    recs, _stats = deobfuscate_dex_bytes(b.build())
    assert recs == ()


def test_budget_cumulative_spent_sec_survives_external_parse_sleep() -> None:
    """Finding #1: time spent outside deobfuscate_dex_bytes (e.g. Androguard DEX()) must not pre-expire DeobfBudget."""
    dex_bytes, expected = _build_all_patterns_dex()
    budget = DeobfBudget(max_wall_sec=0.05)
    # Simulate Androguard DEX() taking longer than max_wall_sec before deobf runs.
    time.sleep(0.08)
    recs, stats = deobfuscate_dex_bytes(dex_bytes, budget=budget)
    values = {r.value for r in recs}
    for secret in expected.values():
        assert secret in values
    assert stats["budget_exhausted"] is False
    assert 0.0 <= budget.spent_sec < 0.05

    # Once cumulative spent_sec exhausts max_wall_sec, subsequent calls stop cleanly.
    budget.spent_sec = budget.max_wall_sec
    recs2, stats2 = deobfuscate_dex_bytes(dex_bytes, budget=budget)
    assert recs2 == ()
    assert stats2["budget_exhausted"] is True


def test_max_methods_cap_in_pass1_still_executes_pass2_targets() -> None:
    """Finding #2: hitting max_methods=6 in Pass 1 must still execute Pass 2 on collected targets."""
    dex_bytes, expected = _build_all_patterns_dex()
    budget = DeobfBudget(max_methods=6)
    recs, stats = deobfuscate_dex_bytes(dex_bytes, budget=budget)
    assert budget.methods_attempted == 6
    assert stats["methods_attempted"] == 6
    assert stats["methods_completed"] + stats["methods_skipped"] == 6
    assert stats["methods_interrupted"] == stats["methods_truncated"] == stats["methods_not_reached"] == 0
    assert stats["budget_exhausted"] is True
    values = {r.value for r in recs}
    # The first 6 methods (sorted by DEX method_id) include StringFog (5) + AppConfig.inlineDecode (1).
    assert expected["inline_url"] in values
    assert len(recs) >= 1


def _build_adversarial_nested_array_and_huge_class_data_dex() -> bytes:
    """Build a synthetic DEX with nested VALUE_ARRAY (0x1C inside 0x1C) + 65,000-entry class_data_item."""
    # Craft valid header + 1 string ("Lcom/example/Adv;"), 1 type, 1 class pointing to huge class_data + nested static_values.
    header_size = 0x70
    str_off = header_size
    type_off = str_off + 4
    class_off = type_off + 4
    data_off = class_off + 32

    data = bytearray()
    # 1) string_data_item at data_off
    s_data_off = data_off + len(data)
    desc = b"Lcom/example/Adv;"
    data.extend(_uleb128(len(desc)))
    data.extend(desc)
    data.append(0)

    # 2) encoded_array_item (static_values): 1 element containing deeply nested 0x1C arrays
    sv_off = data_off + len(data)
    data.extend(_uleb128(1))
    # outer VALUE_ARRAY (size=1) -> inner VALUE_ARRAY (size=1) -> byte 0x41
    data.extend(b"\x1c\x01\x1c\x01\x00\x41")

    # 3) huge class_data_item: 0 static fields, 0 inst fields, 65000 direct methods (all code_off=0), 0 virtual methods
    cd_off = data_off + len(data)
    data.extend(_uleb128(0))
    data.extend(_uleb128(0))
    data.extend(_uleb128(65000))
    data.extend(_uleb128(0))
    data.extend(b"\x00\x00\x00" * 65000)

    tables = bytearray()
    tables.extend(struct.pack("<I", s_data_off))
    tables.extend(struct.pack("<I", 0))
    tables.extend(struct.pack("<8I", 0, 1, 0, 0, 0xFFFFFFFF, 0, cd_off, sv_off))

    file_size = header_size + len(tables) + len(data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into(
        "<20I", header, 32,
        file_size, header_size, 0x12345678, 0, 0, 0,
        1, str_off, 1, type_off, 0, 0, 0, 0, 0, 0, 1, class_off, len(data), data_off,
    )
    return bytes(header + tables + data)


@pytest.mark.wallclock
def test_adversarial_nested_value_array_and_65k_class_data_bounded() -> None:
    """Finding #3: nested VALUE_ARRAY and 65k class_data entries must finish well under 250ms."""
    raw = _build_adversarial_nested_array_and_huge_class_data_dex()
    t0 = time.monotonic()
    recs, stats = deobfuscate_dex_bytes(raw)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert recs == ()
    assert stats["budget_exhausted"] is True
    assert elapsed_ms < 250.0


def test_merge_deobf_records_prioritizes_deobf_strings_at_200k_raw_limit() -> None:
    """Finding #11c: APKs hitting DecodeLimits.records (200,000) must still preserve recovered deobf strings."""
    from fxapk.core.apk import _merge_deobf_records
    from fxapk.core.dex_records import DecodeLimits
    from fxapk.core.observations import DexStringRecord

    limits = DecodeLimits()
    raw_rec = DexStringRecord("raw_placeholder", {"source_kind": "main"}, {"byte_offset": 0, "offset_unit": "dex-bytes"})
    raw_records = (raw_rec,) * limits.records
    deobf = [
        DexStringRecord(
            f"https://recovered{i}.example/api",
            {"kind": "dex_static_deobf", "extractor": "dex-string-deobf-v1", "deobf_kind": "stringfog_xor", "dex_name": "classes.dex"},
            {"class_descriptor": "Lcom/example/A;", "method_name": "m", "code_offset": i, "offset_unit": "dex-code-units"},
        )
        for i in range(3)
    ]
    report: dict[str, Any] = {
        "status": "complete",
        "visited": limits.records,
        "decoded": limits.records,
        "reserved_chars": limits.records * len(raw_rec.value),
    }
    merged, out_report = _merge_deobf_records(
        raw_records, report, deobf, limits, stats={"elapsed_ms": 12.5, "budget_exhausted": False},
    )
    assert len(merged) == limits.records
    assert [r.value for r in merged[-3:]] == [r.value for r in deobf]
    assert out_report["deobf_recovered_count"] == 3
    assert out_report["status"] == "partial"
    assert out_report["decoded"] == limits.records
