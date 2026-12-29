"""Bounded, offline observation of normal arm64 library initialization.

Only named destination variables, resource identities and call offsets leave
the worker. No arbitrary entry points, memory exports, real system calls,
keychain, sockets or host file access are available to the guest.
"""

from __future__ import annotations

import importlib
import json
import re
import struct
import threading
import time
from collections import deque
from typing import Any, overload

from fxapk.core.macho_static import load_plist_safely
from fxapk.core.unicorn_runtime import arm64_engine, load_unicorn, runtime_identity

from .macho import Image, PAGE
from .ios_arguments import inspect_arguments, record_lookup
from .model import Gap, Row, target, sha
from .objc_guest import Classes, executable, tail_binding

uc = load_unicorn()
reg = importlib.import_module("unicorn.arm64_const")
UC_ARM64_REG_PC = reg.UC_ARM64_REG_PC
UC_ARM64_REG_X0 = reg.UC_ARM64_REG_X0
UC_ARM64_REG_LR = reg.UC_ARM64_REG_LR
UC_ARM64_REG_SP = reg.UC_ARM64_REG_SP
STACK = 0x4000000
STUBS = 0x5000000
HALT = STUBS + 0xFFF0
ONCE_RETURN = HALT - 4
MAX_INITIALIZERS = 8
LIBRARY_SECONDS = 30
_AMBIGUOUS = object()


def _bounded(n: int, cap: int = 2 << 20) -> None:
    if not 0 <= n <= cap:
        raise Gap("object_budget")


class Initializer:
    def __init__(self, image: Image, root: str, bundle: str, media: dict[str, bytes]):
        self.image = image
        self.bundle = bundle
        self.root = "/" + root
        self.media = media
        self.u = u = arm64_engine(uc)
        for seg in image.segments:
            size = (seg.size + PAGE - 1) & -PAGE
            u.mem_map(seg.va, size, uc.UC_PROT_ALL)
            if seg.file_size:
                u.mem_write(seg.va, image.blob[seg.offset : seg.offset + seg.file_size])
            u.mem_protect(seg.va, size, seg.prot)
        self.obj: dict[int, Any] = {0: None}
        self.invalid_task = 0
        self.classes: dict[str, int] = {}
        self.local = Classes(image)
        self.once: list[tuple[int, int, int, int]] = []
        self.once_done: set[int] = set()
        self.methods = self.once_completed = 0
        self.console_bytes = 0
        self.mutexes: dict[int, Any] = {}
        self.weak_slots: set[int] = set()
        self.boundary: str | None = None
        self.block_history: deque[tuple[int, int]] = deque(maxlen=4)
        self.boundary_observation: Row | None = None
        self.boundary_arguments: Row | None = None
        self.last_lookup: tuple[int, int, int] | None = None
        self.exit_proof: Row = {}
        self.last_text = self.last_stub = -1
        self.last_transfer: str | None = None
        self.text_start, self.text_size = image.sections.get("__text", (0, 0))
        self.nxt = 0x1000000
        self.bound: dict[int, str] = {}
        self.fail = ""
        self.stop_site: str | None = None
        self.memio: list[Row] = []
        self.docs: dict[int, Row] = {}
        self.prior_reads = self.prior_documents = 0
        self.index = 0
        self.started = False
        self.observed: dict[tuple[int, str, bool], Row] = {}
        self.count = 0
        self.object_bytes = 0
        u.mem_map(self.nxt, 0x2000000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        u.mem_map(STACK, 0x100000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        u.mem_map(STUBS, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for addr, name in image.bindings.items():
            if name.startswith("_OBJC_CLASS_$_"):
                tag = name.split("$_")[-1]
                if tag not in self.classes:
                    self.classes[tag] = self.new(("NSClass", tag))
                self.ptr(addr, self.classes[tag])
            elif name == "___stack_chk_guard":
                guard = self.alloc(8)
                self.ptr(guard, 0x1434210300)
                self.ptr(addr, guard)
            elif name == "_UIBackgroundTaskInvalid":
                # Opaque invalid identifier, never a grant of background execution.
                if not self.invalid_task:
                    self.invalid_task = self.alloc(8)
                    self.ptr(self.invalid_task, 0xFFFFFFFFFFFFFFFF)
                self.ptr(addr, self.invalid_task)
            elif any(
                image.contains(sec, addr, 8)
                for sec in ("__got", "__la_symbol_ptr", "__nl_symbol_ptr")
            ):
                stub = STUBS + 4 * len(self.bound)
                if stub >= ONCE_RETURN:
                    raise Gap("too_many_imports")
                self.bound[stub] = name
                self.ptr(addr, stub)
        u.hook_add(uc.UC_HOOK_CODE, self.system, begin=STUBS, end=HALT - 1)
        u.hook_add(uc.UC_HOOK_BLOCK, self._block)
        if not 1 <= len(image.roles) <= 32:
            raise Gap("unsupported_slot_count")
        for slot in image.roles:
            u.hook_add(uc.UC_HOOK_MEM_WRITE, self.observe, begin=slot, end=slot + 7)
        self.initial_cpu = u.context_save()

    def observe(self, u, access, addr, size, value, unused):
        if addr in self.image.roles and size == 8:
            self._record(addr, value, self.pc())

    def _record(self, slot: int, pointer: int, site: int) -> None:
        # Sample only actual writes to named slots. A value left by the
        # previous constructor is never a new observation by itself.
        value = self.obj.get(pointer)
        if value is None and self.image.contains("__cfstring", pointer, 32):
            value = self.objv(pointer)
        endpoint = target(value)
        if endpoint:
            key = (slot, endpoint["url"], endpoint["redacted"])
            if key not in self.observed:
                _bounded(len(self.observed), 127)
                self.observed[key] = {"slot": slot, "write": site, "endpoint": endpoint}

    def _channels(self) -> dict[int, str]:
        channels = {}
        for addr in self.image.labels:
            value = self.obj.get(self.ptr(addr))
            # Do not export arbitrary values from label slots.
            if isinstance(value, str) and re.fullmatch(
                r"[A-Za-z]{1,12}(?:zjc|mnc|mnemonic|key|pk|seed)[0-9]{1,4}", value, re.I
            ):
                channels[addr] = value
        return channels

    def _entered(self, u, addr, size, unused):
        self.started = True

    def _block(self, u, addr, size, unused):
        # Record the actual last guest block. A jump to the sentinel is
        # insufficient to prove a return, as is a restored stack alone.
        self.block_history.append((addr, addr + size - 4))
        if self.text_start <= addr < self.text_start + self.text_size:
            self.last_text = addr + size - 4
            self.last_stub = -1
            self.last_transfer = None
        elif self.image.contains("__stubs", addr, 12) and size == 12:
            self.last_stub = addr
        elif not STUBS <= addr <= HALT:
            self.last_text = self.last_stub = -1
            self.last_transfer = None

    def _return_type(self, lr: int, entry: int) -> str | None:
        if not executable(self.image, self.last_text) or self.u.reg_read(UC_ARM64_REG_LR) != lr:
            return None
        if not entry <= self.last_text < self.image.function_limit(entry):
            return None
        if self.last_stub == -1 and self.last_transfer is None:
            if self.image.read(self.last_text, 4) == b"\xc0\x03\x5f\xd6":
                return "ret"
        if self.last_transfer == "_objc_release" and tail_binding(
            self.image, self.last_text, self.last_stub
        ) == self.last_transfer:
            return "modeled_tail_call"
        return None

    def _execute(self, entry: int, timeout_us: int) -> str:
        self.started = False
        self.fail = ""
        self.stop_site = None
        self.exit_proof = {}
        self.methods = self.once_completed = 0
        self.boundary = None
        self.block_history.clear()
        self.boundary_observation = None
        self.boundary_arguments = self.last_lookup = None
        self.last_text = self.last_stub = -1
        self.last_transfer = None
        self.observed.clear()
        self.u.context_restore(self.initial_cpu)
        self.u.mem_write(STACK, bytes(0x100000))
        self.u.reg_write(UC_ARM64_REG_SP, STACK + 0xFE000)
        self.u.reg_write(UC_ARM64_REG_LR, HALT)
        monitor = self.u.hook_add(uc.UC_HOOK_CODE, self._entered, begin=entry, end=entry)
        try:
            self.u.emu_start(entry, HALT, timeout=timeout_us, count=24_000_000)
        finally:
            self.u.hook_del(monitor)
        if self.fail:
            return self.fail
        if not self.started or self.pc() != HALT:
            return "initialization_limit"
        if self.u.reg_read(UC_ARM64_REG_SP) != STACK + 0xFE000:
            return "initializer_stack_unbalanced"
        kind = self._return_type(HALT, entry)
        if not kind or self.once:
            return "initializer_return_unverified"
        self.exit_proof = {
            "return_kind": kind,
            "return_site": hex(self.last_text),
            "return_limit": hex(self.image.function_limit(entry)),
        }
        if kind == "modeled_tail_call":
            self.exit_proof.update(return_stub=hex(self.last_stub), return_service="objc_release")
        return "returned"

    def run(self, *, allow_empty: bool = False) -> Row:
        """Keep globals between successful constructors, never after a fault.

        A fresh guest after a failure is a separate partial observation. The
        untrusted package cannot supply a caller-selected address.
        """
        vm = self
        deadline = time.monotonic() + LIBRARY_SECONDS
        reset = False
        runs: list[Row] = []
        reads: list[Row] = []
        documents: list[Row] = []
        observations: list[Row] = []
        seen: dict[tuple[int, str, bool], Row] = {}
        for index, entry in enumerate(self.image.initializers):
            row: Row = {
                "index": index,
                "entry": hex(entry) if entry is not None else None,
                "started": False,
                "completed": False,
                "stop": "not_started",
                "read_indices": [],
                "document_indices": [],
                "target_indices": [],
                "context": "not_started",
            }
            runs.append(row)
            if entry is None:
                row["stop"] = "unsupported_initializer"
                reset = True
                continue
            if index >= MAX_INITIALIZERS or time.monotonic() >= deadline:
                row["stop"] = "initializer_budget"
                continue
            if reset:
                try:
                    vm = Initializer(self.image, self.root[1:], self.bundle, self.media)
                except Exception:
                    row["stop"] = "initializer_reset_failed"
                    continue
            row["context"] = (
                "fresh_after_failure" if reset else "initial" if not index else "sequential"
            )
            start_read, start_doc = len(vm.memio), len(vm.docs)
            vm.prior_reads = len(reads) - start_read
            vm.prior_documents = len(documents) - start_doc
            vm.index = index
            remaining = max(1, int((deadline - time.monotonic()) * 1_000_000))
            try:
                stop = vm._execute(entry, min(22_000_000, remaining))
            except Gap as exc:
                stop = str(exc)
            except uc.UcError:
                stop = "initializer_guest_fault"
            except Exception:
                stop = "initializer_execution_error"
            row.update(started=vm.started, completed=vm.started and stop == "returned", stop=stop)
            row.update(guest_method_count=vm.methods, once_completed=vm.once_completed)
            if vm.boundary:
                row["runtime_boundary"] = vm.boundary
            if vm.boundary_observation:
                row["boundary_observation"] = vm.boundary_observation
            if vm.boundary_arguments:
                row["boundary_arguments"] = vm.boundary_arguments
            if row["completed"]:
                row.update(vm.exit_proof)
            if vm.stop_site is not None:
                row["stop_site"] = vm.stop_site
            reset = not row["completed"]
            for doc in list(vm.docs.values())[start_doc:]:
                row["document_indices"].append(len(documents))
                documents.append(doc)
            for read in vm.memio[start_read:]:
                row["read_indices"].append(len(reads))
                reads.append(read)
            if not vm.started:
                continue
            tags = vm._channels() if vm.observed else {}
            for key, observed in vm.observed.items():
                if key in seen:
                    # A second *actual* write is separately attributable even
                    # when deduplication keeps the destination count stable.
                    seen[key].setdefault("additional_writes", []).append(
                        {"initializer_index": index, "write": hex(observed["write"])}
                    )
                    continue
                seen[key] = {**observed, "initializer_index": index, "channels": tags}
                observations.append(seen[key])
        if not runs:
            raise Gap("library_initializer_absent")
        if not observations and not allow_empty:
            raise Gap(
                next((r["stop"] for r in runs if not r["completed"]), "no_observed_destination")
            )
        return {
            "entry": runs[0]["entry"],
            "reads": reads,
            "documents": documents,
            "initializer_runs": runs,
            "observations": observations,
            "engine": "unicorn-" + str(uc.__version__),
            "engine_runtime": runtime_identity(uc),
            "scope": "initializer_only",
            "stop": next((r["stop"] for r in runs if not r["completed"]), "returned"),
        }

    def resource(self, path):
        if not isinstance(path, str) or not path.startswith(self.root):
            raise Gap("resource_out_of_scope")
        name = path[1:]
        if name not in self.media:
            raise Gap("resource_unavailable")
        data = self.media[name]
        _bounded(self.prior_reads + len(self.memio), 31)
        self.memio.append(
            dict(
                initializer_index=self.index,
                member=name,
                size=len(data),
                sha256=sha(data),
                site=hex(self.u.reg_read(UC_ARM64_REG_LR) - 4),
            )
        )
        return self.new(data)

    def pc(self):
        return self.u.reg_read(UC_ARM64_REG_PC)

    def arg(self, i):
        return self.u.reg_read(UC_ARM64_REG_X0 + i)

    def readmem(self, p, n):
        _bounded(n)
        return bytes(self.u.mem_read(p, n))

    @overload
    def ptr(self, p: int) -> int: ...

    @overload
    def ptr(self, p: int, v: int) -> None: ...

    def ptr(self, p: int, v: int | None = None) -> int | None:
        if v is None:
            return struct.unpack("<Q", self.readmem(p, 8))[0]
        self.u.mem_write(p, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def alloc(self, n):
        _bounded(n)
        p = self.nxt
        self.nxt += max(16, (n + 15) & ~15)
        if self.nxt > 0x3000000:
            raise MemoryError()
        return p

    def new(self, v):
        if v is _AMBIGUOUS:
            raise Gap("guest_ambiguous_dictionary_value")
        if v is None:
            return 0
        if isinstance(v, (str, bytes, bytearray)):
            _bounded(len(v))
            self.object_bytes += len(v)
            _bounded(self.object_bytes, 64 << 20)
        a = self.alloc(16)
        self.obj[a] = v
        return a

    def objv(self, a: int) -> Any:
        if a in self.obj:
            return self.obj[a]
        if (
            self.image.contains("__cfstring", a, 32)
            and (a - self.image.sections["__cfstring"][0]) % 32 == 0
        ):
            flag, p, n = struct.unpack("<QQQ", self.readmem(a + 8, 24))
            v = (
                self.readmem(p, n * 2).decode("utf-16le")
                if flag & 16
                else self.readmem(p, n).decode("utf8")
            )
            self.obj[a] = v
            return v
        raise Gap("objc_object_not_modeled")

    def cstr(self, a, n=0x20000):
        buf = bytearray()
        for i in range(0, n, 8):
            block = self.readmem(a + i, 8)
            if b"\0" in block:
                return bytes(buf) + block.split(b"\0", 1)[0]
            buf.extend(block)
        raise ValueError("unterminated")

    def raw(self, v):
        if not v:
            return 0
        a = self.alloc(len(v))
        self.u.mem_write(a, bytes(v))
        return a

    def sp(self, i=0):
        return self.ptr(self.u.reg_read(UC_ARM64_REG_SP) + 8 * i)

    def _once_enter(self, token: int, block: int) -> None:
        # Only the actual callback may complete the predicate. Never treat a
        # jump to the continuation, or an unresolved external call, as success.
        if token % 8 or not any(
            self.image.contains(n, token, 8) for n in ("__data", "__bss", "__common")
        ):
            raise Gap("once_predicate_unsupported")
        if token in self.once_done and self.ptr(token) == 0xFFFFFFFFFFFFFFFF:
            self.u.reg_write(UC_ARM64_REG_PC, self.u.reg_read(UC_ARM64_REG_LR))
            return
        if self.ptr(token) or self.once or len(self.once_done) >= 64:
            raise Gap("once_state_unsupported")
        sp = self.u.reg_read(UC_ARM64_REG_SP)
        stack = STACK <= sp <= block <= STACK + 0x100000 - 32
        if stack:
            valid = self.bound.get(self.ptr(block)) == "__NSConcreteStackBlock"
        else:
            valid = (
                self.image.contains("__const", block, 32)
                and self.image.bindings.get(block) == "__NSConcreteGlobalBlock"
            )
        if not valid:
            raise Gap("once_block_unsupported")
        callback, desc = self.ptr(block + 16), self.ptr(block + 24)
        if not executable(self.image, callback) or not self.image.contains("__const", desc, 16):
            raise Gap("once_callback_unsupported")
        size = self.ptr(desc + 8)
        if not 32 <= size <= 4096 or (
            block + size > STACK + 0x100000 if stack else not self.image.contains("__const", block, size)
        ):
            raise Gap("once_block_unsupported")
        self.once.append((token, self.u.reg_read(UC_ARM64_REG_LR), sp, callback))
        self.u.reg_write(UC_ARM64_REG_X0, block)
        self.u.reg_write(UC_ARM64_REG_LR, ONCE_RETURN)
        self.u.reg_write(UC_ARM64_REG_PC, callback)

    def _once_return(self) -> None:
        if not self.once or not self._return_type(ONCE_RETURN, self.once[-1][3]):
            raise Gap("once_return_unverified")
        token, address, sp, _ = self.once[-1]
        if self.u.reg_read(UC_ARM64_REG_SP) != sp or self.ptr(token):
            raise Gap("once_state_unsupported")
        self.ptr(token, 0xFFFFFFFFFFFFFFFF)
        self.once.pop()
        self.once_done.add(token)
        self.once_completed += 1
        self.u.reg_write(UC_ARM64_REG_LR, address)
        self.u.reg_write(UC_ARM64_REG_PC, address)

    def _allocate_local(self, address: int) -> int:
        cls = self.local.resolve(address)
        if cls is None or cls.address != address:
            raise Gap("objc_class_not_modeled")
        pointer = self.alloc(cls.size)
        self.ptr(pointer, address)
        self.local.instances[pointer] = cls
        return pointer

    def _dispatch(self, sel: str, target: int) -> bool:
        cls = self.local.resolve(target)
        if cls is None:
            return False
        is_class = target == cls.address
        if not is_class and self.ptr(target) != cls.address:
            raise Gap("objc_class_changed")
        imp = (cls.meta if is_class else cls.instance).get(sel)
        if imp is not None:
            self.methods += 1
            _bounded(self.methods, 4096)
            # The immutable image's IMP executes in the current guest, with
            # the original ARM64 argument registers and return address.
            self.u.reg_write(UC_ARM64_REG_PC, imp)
            return True
        if sel == "class":
            answer = cls.address
        elif not is_class and sel == "init":
            answer = target  # plain NSObject.init, no local override
        elif is_class and sel == "alloc":
            answer = self._allocate_local(target)
        else:
            raise Gap("objc_method_not_modeled")
        self.u.reg_write(UC_ARM64_REG_X0, answer)
        self.u.reg_write(UC_ARM64_REG_PC, self.u.reg_read(UC_ARM64_REG_LR))
        return True

    def system(self, u, addr, sz, _):
        api = self.bound.get(addr, "")
        lookup, self.last_lookup = self.last_lookup, None
        try:
            self.count += 1
            if self.count > 2500000:
                raise TimeoutError()
            if addr == ONCE_RETURN:
                self._once_return()
                return
            a = [self.arg(i) for i in range(8)]
            if api == "_dispatch_once":
                self._once_enter(a[0], a[1])
                return
            if api == "_objc_msgSend":
                sel = self.cstr(a[1], 256).decode("ascii")
                if not re.fullmatch("[a-zA-Z_$0-9:.]+", sel):
                    raise ValueError("unsupported selector")

                if self._dispatch(sel, a[0]):
                    return
                value = 0 if not a[0] else self.send(sel, *a)
            else:
                value = self.osfn(api, *a)
                if api == "_objc_getClass":
                    self.last_lookup = record_lookup(self, addr, value)
            self.last_transfer = api
            u.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))
        except Exception as exc:
            site = self.u.reg_read(UC_ARM64_REG_LR) - 4
            if self.boundary and len(self.block_history) >= 3:
                from .ios_boundary import observed_boundary

                try:
                    # A tail B does not write LR. Prefer the verified transfer
                    # to the actual import stub over an older caller's LR.
                    proof = observed_boundary(
                        self.image, list(self.block_history), addr, self.block_history[-3][1]
                    )
                    if proof:
                        self.boundary_observation = proof
                        self.boundary_arguments = inspect_arguments(self, addr, proof, lookup)
                        site = int(proof["site"], 16)
                except (Gap, ValueError, struct.error):
                    self.boundary_observation = None
            if self.image.contains("__text", site, 4):
                self.stop_site = hex(site)
            if isinstance(exc, Gap):
                self.fail = str(exc)
            elif isinstance(exc, NotImplementedError):
                self.fail = (
                    "objc_selector_not_modeled"
                    if api == "_objc_msgSend"
                    else "unsupported_system_service"
                )
            elif isinstance(exc, TimeoutError):
                self.fail = "initialization_limit"
            else:
                self.fail = "unsupported_guest_operation"
            u.emu_stop()

    def _mutex(self, api: str, addr: int, attr: int) -> int:
        # Single-thread guest, normal attributes only. No native pointers
        # cross this boundary. Contention is a stop, never a simulated lock.
        if api == "_pthread_mutex_init":
            span = range(addr, addr + 64)
            if attr or addr % 8 or not any(
                base + 8 <= addr and span.stop <= base + cls.size
                for base, cls in self.local.instances.items()
            ):
                raise Gap("guest_mutex_unsupported")
            if len(self.mutexes) >= 128 or any(abs(p - addr) < 64 for p in self.mutexes):
                raise Gap("guest_mutex_conflict")
            self.mutexes[addr] = threading.Lock()
        else:
            lock = self.mutexes.get(addr)
            if lock is None:
                raise Gap("guest_mutex_missing")
            if api == "_pthread_mutex_lock":
                if not lock.acquire(blocking=False):
                    raise Gap("guest_mutex_contended")
            elif api == "_pthread_mutex_unlock" and lock.locked():
                lock.release()
            elif api == "_pthread_mutex_destroy" and not lock.locked():
                del self.mutexes[addr]
            else:
                raise Gap("guest_mutex_state")
        return 0

    def osfn(self, api, x, y, z, t, a, b, c, d):
        if api in ("_pthread_mutex_init", "_pthread_mutex_lock", "_pthread_mutex_unlock", "_pthread_mutex_destroy"):
            return self._mutex(api, x, y)
        if api in ("_objc_initWeak", "_objc_storeWeak"):
            if y and y not in self.local.instances and y not in self.obj:
                raise Gap("guest_weak_target")
            _bounded(len(self.weak_slots), 1023)
            self.ptr(x, y)
            self.weak_slots.add(x)
            return y
        if api == "_printf":
            # Fixed-size virtual output sink. Never use an untrusted format
            # string on the host, and never persist or forward guest text.
            fmt = self.cstr(x, 4096)
            if fmt.count(b"%") != 1 or b"%s" not in fmt:
                raise Gap("guest_format_unsupported")
            length = len(fmt) - 2 + len(self.cstr(self.sp()))
            _bounded(self.console_bytes + length, 1 << 20)
            self.console_bytes += length
            return length
        if api in ("_MSHookMessageEx", "_method_setImplementation", "_method_exchangeImplementations"):
            self.boundary = "method_registration"
            raise Gap("external_runtime_registration")
        if api == "_objc_msgSendSuper2":
            receiver, superclass = self.ptr(x), self.ptr(x + 8)
            cls = self.local.instances.get(receiver)
            if cls is None or cls.address != superclass or self.cstr(y, 256) != b"init":
                raise Gap("objc_super_not_modeled")
            return receiver  # only direct NSObject subclasses are admitted
        if api in ("_objc_getClass", "_objc_lookUpClass"):
            # Only resolve existing Foundation imports in the virtual image.
            # A missing class must not force a guest "class absent" branch.
            name = self.cstr(x, 128).decode("ascii")
            if not name.startswith("NS") or name not in self.classes:
                raise Gap("objc_class_not_modeled")
            return self.classes[name]
        if api in (
            "_objc_retain",
            "_objc_retainAutoreleasedReturnValue",
            "_objc_autorelease",
            "_objc_autoreleaseReturnValue",
            "_objc_unsafeClaimAutoreleasedReturnValue",
            "_objc_retainAutorelease",
            "_objc_retainAutoreleaseReturnValue",
            "_objc_retainBlock",
            "_objc_release",
            "_free",
            "_objc_autoreleasePoolPop",
        ):
            return x
        if api == "_objc_storeStrong":
            self.ptr(x, y)
            if x in self.image.roles:
                self._record(x, y, self.u.reg_read(UC_ARM64_REG_LR) - 4)
            return 0
        if api == "_objc_alloc":
            if x in self.local.declared:
                return self._allocate_local(x)
            return self.new(("allocated", self.objv(x)[1]))
        if api == "_objc_autoreleasePoolPush":
            return self.alloc(16)
        if api == "_malloc":
            return self.alloc(x)
        if api == "_strlen":
            return len(self.cstr(x))
        if api == "_strtoul":
            v = self.cstr(x, 256)
            n = int(v, z)
            if y:
                self.ptr(y, x + len(v))
            return n
        if api in ("_memset", "_bzero"):
            val = 0 if api == "_bzero" else y & 255
            n = y if api == "_bzero" else z
            _bounded(n)
            self.u.mem_write(x, bytes([val]) * n)
            return x
        if api in ("_memcpy", "_memmove", "___memcpy_chk"):
            if api == "___memcpy_chk":
                _bounded(z, t)
            self.u.mem_write(x, self.readmem(y, z))
            return x
        if api == "_CCCrypt":
            # Standard system service for guest requests. Never serialize function arguments or contents.
            backend = importlib.import_module("cryptography.hazmat.primitives.ciphers")
            Cipher, algorithms, modes = backend.Cipher, backend.algorithms, backend.modes
            padding = importlib.import_module("cryptography.hazmat.primitives.padding")
            if x not in (0, 1) or y != 0 or z & ~3 or a not in (16, 24, 32) or d > 131072:
                raise Gap("unsupported_system_service")
            dst, cap, done = self.sp(), self.sp(1), self.sp(2)
            if done:
                self.ptr(done, 0)
            stream = Cipher(
                algorithms.AES(self.readmem(t, a)),
                modes.ECB() if z & 2 else modes.CBC(self.readmem(b, 16) if b else bytes(16)),
            )

            def apply(provider, src):
                return provider.update(src) + provider.finalize()

            try:
                buf = self.readmem(c, d)
                if x == 0 and z & 1:
                    buf = apply(padding.PKCS7(128).padder(), buf)
                result = apply(stream.encryptor() if x == 0 else stream.decryptor(), buf)
                if x == 1 and z & 1:
                    result = apply(padding.PKCS7(128).unpadder(), result)
            except ValueError:
                return -4304
            if len(result) > cap:
                return -4301
            if result:
                self.u.mem_write(dst, result)
            if done:
                self.ptr(done, len(result))
            return 0
        raise NotImplementedError()

    def send(self, sel, target, cmd, a, b, c, d, e, f):
        ob = self.objv
        mk = self.new
        v = ob(target)
        enc = {4: "utf-8", 1: "ascii", 10: "utf-16", 5: "latin1"}
        if sel == "sharedApplication":
            if v not in (("NSClass", "UIApplication"), ("NSClass", "NSApplication")):
                raise Gap("objc_selector_not_modeled")
            self.boundary = "application_lifecycle"
            raise Gap("application_state_unavailable")
        if sel == "mainBundle":
            return mk(("instance", "bundle"))
        if sel == "bundleIdentifier":
            return mk(self.bundle)
        if sel == "privateFrameworksPath":
            return mk(self.root + "Frameworks")
        if sel in ("resourcePath", "bundlePath"):
            return mk(self.root.rstrip("/"))
        if sel == "pathForResource:ofType:" and v == ("instance", "bundle"):
            leaf, ext = ob(a), ob(b)
            if not isinstance(leaf, str) or not isinstance(ext, str) or not all(
                re.fullmatch(r"[\w. -]{1,128}", p) and p not in (".", "..") for p in (leaf, ext)
            ):
                raise Gap("resource_out_of_scope")
            path = self.root + leaf + "." + ext
            if path[1:] not in self.media:
                raise Gap("resource_unavailable")
            return mk(path)
        if sel == "dictionaryWithContentsOfFile:" and v == ("NSClass", "NSDictionary"):
            content = ob(self.resource(ob(a)))
            value, reason = load_plist_safely(content, max_bytes=512 << 10)
            if reason or not isinstance(value, dict):
                raise Gap("resource_plist_unsupported")
            _bounded(self.prior_documents + len(self.docs), 31)
            p = mk(value)
            self.docs[p] = dict(
                initializer_index=self.index, last_file_read=self.memio[-1]["member"],
                site=self.memio[-1]["site"], is_object=True, format="plist",
                field_count=len(value), seen=[],
            )
            return p
        if sel == "allKeys" and isinstance(v, dict):
            return mk(list(v))
        if sel == "containsObject:" and isinstance(v, list):
            return int(ob(a) in v)
        if sel == "dictionaryWithDictionary:" and isinstance(ob(a), dict):
            return mk(dict(ob(a)))
        if sel == "dictionary" and v in (("NSClass", "NSDictionary"), ("NSClass", "NSMutableDictionary")):
            return mk({})
        if sel == "numberWithUnsignedInteger:" and v == ("NSClass", "NSNumber"):
            return mk(a)
        if sel == "arrayWithObjects:count:" and v in (("NSClass", "NSArray"), ("NSClass", "NSMutableArray")):
            _bounded(b, 1024)
            items = [ob(self.ptr(a + i * 8)) for i in range(b)]
            if any(item is None for item in items):
                raise Gap("guest_collection_invalid")
            return mk(items)
        if sel == "dictionaryWithObjects:forKeys:count:" and v in (("NSClass", "NSDictionary"), ("NSClass", "NSMutableDictionary")):
            _bounded(c, 1024)
            pairs = {}
            for i in range(c):
                key, item = ob(self.ptr(b + i * 8)), ob(self.ptr(a + i * 8))
                if not isinstance(key, (str, int)) or item is None:
                    raise Gap("guest_collection_invalid")
                # Do not select a winner when duplicate keys disagree.
                # Key existence is known, but reading its value must stop.
                pairs[key] = _AMBIGUOUS if key in pairs and pairs[key] != item else item
            return mk(pairs)
        if sel == "stringByAppendingPathComponent:":
            return mk(v.rstrip("/") + "/" + ob(a).lstrip("/"))
        if sel in ("dataWithContentsOfFile:options:error:", "dataWithContentsOfFile:"):
            if sel.endswith("error:") and c:
                self.ptr(c, 0)
            return self.resource(ob(a))
        if sel in ("length", "count"):
            return len(v)
        if sel == "dataUsingEncoding:":
            return mk(v.encode(enc[a]))
        if sel == "initWithData:encoding:":
            try:
                return mk(ob(a).decode(enc[b]))
            except UnicodeDecodeError:
                return 0
        if sel == "UTF8String":
            return self.raw(v.encode("utf8") + b"\0")
        if sel in ("bytes", "mutableBytes"):
            return self.raw(v)
        if sel == "characterAtIndex:":
            return ord(v[a])
        if sel in ("stringWithUTF8String:", "initWithUTF8String:"):
            return mk(self.cstr(a).decode("utf8"))
        if sel in ("stringWithCString:encoding:", "initWithCString:encoding:"):
            return mk(self.cstr(a).decode(enc[b]))
        if sel in ("string", "init"):
            if sel == "init" and isinstance(v, tuple) and v[0] == "allocated":
                if v[1] in ("NSArray", "NSMutableArray"):
                    return mk([])
                if v[1] in ("NSDictionary", "NSMutableDictionary"):
                    return mk({})
                if v[1] in ("NSData", "NSMutableData"):
                    return mk(bytearray())
                if v[1] == "NSLock":
                    return mk(("instance", "lock"))
                if v[1] not in ("NSString", "NSMutableString"):
                    raise Gap("objc_init_not_modeled")
            return mk("")
        if sel == "stringWithString:":
            return mk(ob(a))
        if sel == "substringWithRange:":
            return mk(v[a : a + b])
        if sel == "substringFromIndex:":
            return mk(v[a:])
        if sel == "substringToIndex:":
            return mk(v[:a])
        if sel == "stringByAppendingString:":
            return mk(v + ob(a))
        if sel == "stringByReplacingOccurrencesOfString:withString:":
            _bounded(len(v) + v.count(ob(a)) * max(0, len(ob(b)) - len(ob(a))))
            return mk(v.replace(ob(a), ob(b)))
        if sel == "stringByReplacingOccurrencesOfString:withString:options:range:":
            part = v[d : d + e]
            if c == 1024:
                _bounded(len(ob(b)), 16)
                if ob(a) not in (
                    r"\s+",
                    r"\s",
                    r"[\r\n]+",
                    r"[\r\n\t ]+",
                    r"\n",
                    r"[\r\n]",
                    r"\\s+",
                ):
                    raise Gap("unsupported_string_pattern")
                piece = re.sub(ob(a), lambda _: ob(b), part)
            elif c == 0:
                _bounded(len(part) + part.count(ob(a)) * max(0, len(ob(b)) - len(ob(a))))
                piece = part.replace(ob(a), ob(b))
            else:
                raise NotImplementedError()
            return mk(v[:d] + piece + v[d + e :])
        if sel == "appendString:":
            _bounded(len(v) + len(ob(a)))
            self.obj[target] = v + ob(a)
            return 0
        if sel in ("class", "copy", "mutableCopy"):
            return target
        if sel == "isKindOfClass:":
            return int(
                isinstance(
                    v,
                    {
                        "NSDictionary": dict,
                        "NSString": str,
                        "NSArray": list,
                        "NSData": bytes,
                        "NSNumber": (bool, int, float),
                    }[ob(a)[1]],
                )
            )
        if sel == "JSONObjectWithData:options:error:":
            if c:
                self.ptr(c, 0)
            value = json.loads(ob(a))
            optr = mk(value)
            _bounded(self.prior_documents + len(self.docs), 31)
            self.docs[optr] = dict(
                initializer_index=self.index,
                last_file_read=self.memio[-1]["member"]
                if self.memio and self.memio[-1]["initializer_index"] == self.index
                else None,
                site=hex(self.u.reg_read(UC_ARM64_REG_LR) - 4),
                is_object=isinstance(value, dict),
                field_count=len(value),
                seen=[],
            )
            return optr
        if sel in ("objectForKeyedSubscript:", "objectForKey:"):
            if target in self.docs and len(self.docs[target]["seen"]) < 64:
                self.docs[target]["seen"].append(
                    dict(
                        initializer_index=self.index,
                        site=hex(self.u.reg_read(UC_ARM64_REG_LR) - 4),
                        present=ob(a) in v,
                    )
                )
            return mk(v.get(ob(a)))
        if sel in ("objectAtIndexedSubscript:", "objectAtIndex:"):
            return mk(v[a])
        if sel == "isEqualToString:":
            return int(v == ob(a))
        if sel == "unsignedIntegerValue" and isinstance(v, int):
            return v & 0xFFFFFFFFFFFFFFFF
        if sel == "intValue":
            return int(v)
        if sel == "lowercaseString":
            return mk(v.lower())
        if sel == "uppercaseString":
            return mk(v.upper())
        if sel == "stringWithCapacity:":
            return mk("")
        if sel == "dataWithCapacity:":
            return mk(bytearray())
        if sel == "dataWithLength:":
            _bounded(a, 0x100000)
            return mk(bytearray(a))
        if sel in ("dataWithBytes:length:", "initWithBytes:length:"):
            return mk(self.readmem(a, b))
        if sel in ("initWithBytes:length:encoding:",):
            return mk(self.readmem(a, b).decode(enc[c]))
        if sel == "appendBytes:length:":
            _bounded(len(v) + b)
            v.extend(self.readmem(a, b))
            return 0
        if sel == "scannerWithString:":
            return mk(("scanner", ob(a)))
        if sel == "scanHexInt:":
            if v[0] != "scanner":
                raise NotImplementedError()
            if not re.fullmatch("[0-9abcdefABCDEF]{1,8}", v[1]):
                return 0
            self.u.mem_write(a, struct.pack("<I", int(v[1], 16)))
            return 1
        if sel == "data":
            return mk(bytearray())
        if sel == "appendData:":
            _bounded(len(v) + len(ob(a)))
            v.extend(ob(a))
            return 0
        if sel == "getBytes:length:":
            self.u.mem_write(a, bytes(v[:b]))
            return 0
        if sel == "getBytes:range:":
            self.u.mem_write(a, bytes(v[b : b + c]))
            return 0
        if sel == "subdataWithRange:":
            return mk(v[a : a + b])
        if sel == "componentsSeparatedByString:":
            return mk(v.split(ob(a)))
        if sel in ("integerValue", "longLongValue"):
            return int(v)
        if sel == "dataWithData:":
            return mk(bytearray(ob(a)))
        if sel == "defaultManager":
            return mk(("instance", "filemanager"))
        if sel in ("fileExistsAtPath:", "fileExistsAtPath:isDirectory:"):
            if b and sel.endswith("isDirectory:"):
                self.u.mem_write(b, b"\0")
            return int(
                isinstance(ob(a), str) and ob(a)[1:] in self.media and ob(a).startswith(self.root)
            )
        if sel == "contentsAtPath:":
            return self.resource(ob(a))
        if sel in ("initWithBase64EncodedString:options:", "initWithBase64EncodedData:options:"):
            import base64
            import binascii

            try:
                return mk(base64.b64decode(ob(a), validate=not (b & 1)))
            except (ValueError, binascii.Error):
                return 0
        if sel == "base64EncodedStringWithOptions:":
            import base64

            if a != 0:
                raise NotImplementedError()
            return mk(base64.b64encode(v).decode("ascii"))
        if sel == "lengthOfBytesUsingEncoding:":
            return len(v.encode(enc[a]))
        if sel == "cStringUsingEncoding:":
            return self.raw(v.encode(enc[a]) + b"\0")
        if sel == "hasPrefix:":
            return int(v.startswith(ob(a)))
        if sel == "hasSuffix:":
            return int(v.endswith(ob(a)))
        if sel in (
            "dataWithBytesNoCopy:length:",
            "initWithBytesNoCopy:length:",
            "dataWithBytesNoCopy:length:freeWhenDone:",
        ):
            return mk(self.readmem(a, b))
        if sel == "stringWithFormat:":
            fmt = ob(a)
            if not isinstance(fmt, str) or len(fmt) > 4096 or fmt.count("%") > 16:
                raise Gap("guest_format_unsupported")
            index = 0
            def replace(match: re.Match[str]) -> str:
                nonlocal index
                if match[0] == "%%":
                    return "%"
                if match[0] == "%":
                    raise Gap("guest_format_unsupported")
                value = self.sp(index)
                index += 1
                if match[0] == "%tu":
                    return str(value)
                text = ob(value)
                if not isinstance(text, str) or len(text) > 65536:
                    raise Gap("guest_format_unsupported")
                return text
            return mk(re.sub(r"%(?:%|@|tu)?", replace, fmt))
        if sel == "boolValue":
            return int(str(v).lower() in ["1", "true", "yes"])
        raise NotImplementedError()
