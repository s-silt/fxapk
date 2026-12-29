"""外部工具进程树所有权执行器：启动、限时、**整树终止**并验证无存活后代。

为什么单独一层：``subprocess.run(timeout=...)`` 超时只杀**直接子进程**。Windows 上 jadx 是
``jadx.bat``——直接子进程是 ``cmd.exe``，真正干活的 ``java``（及其后代）是孙进程，超时后
全部成为孤儿继续吃满 CPU/内存；POSIX 上同理只 SIGKILL 了 shell。取证批处理里这会把机器
拖死，且「工具还在偷偷跑」使清理与 receipt 都不可信。

实现（两条路径同一契约，结果落进 :class:`OwnedRun`）：

- **Windows**：Job Object + 门进程（gate）。先启动一个阻塞读 stdin 的极小 Python 门进程，
  把它 assign 进带 ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` 的 Job，**assign 成功后**才把真实
  命令写给它执行——门在收到命令前不产生任何子进程，故 ``gate -> cmd.exe -> java -> 后代``
  必然全员入 Job，不存在「先启动后入组」的竞态窗口。超时 ``TerminateJobObject`` 一击整树，
  并核对 Job 成员通知及等待原进程句柄退出。跟踪或 assign 失败则**不放行**（fail closed）。
- **POSIX**：``start_new_session=True`` 新进程组，超时杀组并确认成员退出。
  Linux 另以每次启动的随机继承标记追踪嵌套受控子进程，即使内层新建 session 仍可清理。
  无法读取环境且不能证明早于本次启动的同 UID 进程保留为终止未确认，不中断已知后代清理。
  主动清除标记并脱组的对抗性逃逸仍需 cgroup/PID namespace，超出本层。

两条路径在命令正常退出后都**再查一次是否有残留后代**：根进程退出但后代仍在（脱管的
daemon 化 java）时强杀整树并在 ``reason_codes`` 记 ``descendants_after_root_exit``——
这种运行不得算作完整覆盖。

绝不抛（OS 级启动失败转 ``spawn_failed``）；输出统一 utf-8/replace 解码。
"""

from __future__ import annotations

import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from typing import IO, Any

from fxapk.core.redact import safe_exception_text

logger = logging.getLogger(__name__)

#: 门进程放弃码：stdin 在收到命令前就 EOF（父进程 assign 失败后主动收口）→ 未执行任何命令。
_GATE_ABORT_EXIT = 250

# Windows Popen.wait() returns a DWORD, but CPython's sys.exit accepts a
# signed C int. Pass the same 32 bits or high-bit NTSTATUS values become -1.
_EXIT_DWORD = "sys.exit(rc - 0x100000000 if rc >= 0x80000000 else rc)"

#: 门进程源码（单行、无换行，规避命令行换行转义差异）。收到一行 JSON 命令前不 spawn 任何
#: 子进程；EOF → 以 _GATE_ABORT_EXIT 退出。子进程继承门的 stdout/stderr（即父进程的管道）。
_GATE_SOURCE = (
    "import json,os,subprocess,sys;"
    "line=sys.stdin.buffer.readline();"
    "line.strip() or sys.exit(250);"
    "p=json.loads(line);"
    "rc=(subprocess.Popen(p['cmd'],executable=p.get('executable'),"
    "env=(dict(os.environ,__PYVENV_LAUNCHER__=p['launcher']) if p.get('launcher') else None)) "
    "if isinstance(p,dict) else subprocess.Popen(p)).wait();"
    + _EXIT_DWORD
)

#: 持久会话门进程源码：逐字节读 fd 0 到首个换行（绝不预读后续请求字节），随后放行受控子进程继承 fd 0/1/2。
_SESSION_GATE_SOURCE = (
    "exec('import json,os,subprocess,sys\\n"
    "b=bytearray()\\n"
    "while True:\\n"
    " c=os.read(0,1)\\n"
    " if not c or c[0]==10: break\\n"
    " b.extend(c)\\n"
    "if not b.strip(): sys.exit(250)\\n"
    "p=json.loads(b.decode(\"utf-8\"))\\n"
    "e=dict(os.environ,__PYVENV_LAUNCHER__=p[\"launcher\"]) if p.get(\"launcher\") else None\\n"
    "rc=subprocess.Popen(p[\"cmd\"],executable=p.get(\"executable\"),env=e).wait()\\n"
    + _EXIT_DWORD + "')"
)

#: 终止后确认无存活的轮询预算（秒）与间隔。内核回收进程通常毫秒级；5s 是几个数量级的余量。
_QUIESCE_BUDGET = 5.0
_QUIESCE_INTERVAL = 0.05

#: 超时强杀后排空输出管道的兜底预算（秒）：整树已死、管道理应立即 EOF，此值仅防病态挂起。
_DRAIN_BUDGET = 15.0

#: root 正常退出后「是否有脱管后代」判定的宽限（秒）：Job 计数递减/进程表收割与
#: 根进程对象 signaled 之间没有全序保证，立即单次读数会把毫秒级残影误判成脱管后代
#: （CI Windows runner 实测复现）。真脱管后代长驻，宽限不会把它等成不存在。
_ROOT_EXIT_GRACE = 1.0


@dataclass(frozen=True)
class OwnedRun:
    """一次受控执行的完整结局（确定性字段，可直接进 receipt；不含 PID/耗时/临时路径）。"""

    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    #: 是否从头到尾拥有整棵进程树（Windows=Job assign 成功；POSIX=新进程组建立）。
    ownership_complete: bool
    #: 结束时（无论正常/超时/强杀）是否已确认无存活后代。
    termination_complete: bool
    #: 根进程正常退出但仍有后代存活、被本层强杀 → True（该次运行不得算完整覆盖）。
    forced_tree_kill: bool
    reason_codes: tuple[str, ...]
    #: 作业/地址空间限额生效后可读到的峰值；未采样为 None。不是事后截断 stdout。
    peak_memory_bytes: int | None = None
    #: 调用方要求了内存限额且该限额已写进作业或 RLIMIT，命令才被放行。
    memory_limit_enforced: bool = False
    #: Windows 作业活跃进程数限额已写入。POSIX 没有等价的整树进程数硬顶。
    process_limit_enforced: bool = False


class _SpawnFailed(RuntimeError):
    """仅表示 ``Popen`` 本身失败；进程启动后的异常不得冒充启动失败。"""


class OwnedSessionError(RuntimeError):
    """Raised when an OwnedProcessSession cannot establish process-tree ownership or limits."""

    def __init__(self, reason_code: str, message: str | None = None) -> None:
        super().__init__(message or reason_code)
        self.reason_code = reason_code


def _resolve_child_executable(cmd: list[str]) -> str | None:
    """On Windows venvs, bypass the trampoline stub by passing base python as ``executable``."""
    if sys.platform != "win32" or not cmd:
        return None
    # Windows 路径不分大小写、正反斜杠等价：同一个解释器的不同写法都要认出来。
    launcher = os.path.normcase(sys.executable)
    if os.path.normcase(cmd[0]) != launcher:
        return None
    base_exe = getattr(sys, "_base_executable", None)
    if (
        isinstance(base_exe, str)
        and base_exe
        and os.path.normcase(base_exe) != launcher
        and os.path.isfile(base_exe)
    ):
        return base_exe
    return None


class _SessionPipes:
    """Non-blocking line-oriented stdout queue and bounded stderr drainer for persistent sessions."""

    def __init__(
        self,
        stdout: IO[bytes],
        stderr: IO[bytes],
        *,
        max_line_bytes: int,
        max_stderr_bytes: int,
    ) -> None:
        self._streams = (stdout, stderr)
        self._max_line_bytes = max_line_bytes
        self._max_stderr_bytes = max_stderr_bytes
        self.lines: queue.Queue[tuple[str, bytes | None]] = queue.Queue()
        self.cancel = threading.Event()
        self.stdout_eof = threading.Event()
        self.stdout_read_error = threading.Event()
        self.stderr_eof = threading.Event()
        self.stderr_read_error = threading.Event()
        self.stderr_exceeded = threading.Event()
        self._stderr_wake = threading.Event()
        self._stderr_lock = threading.Lock()
        self._stderr_sync_cond = threading.Condition(self._stderr_lock)
        self._stderr_sync_req = 0
        self._stderr_sync_ack = 0
        self._stderr_done = False
        self._stderr_buf = bytearray()
        self._readers = [
            threading.Thread(
                target=self._pump_stdout,
                args=(stdout,),
                name="fxapk-session-stdout",
                daemon=True,
            ),
            threading.Thread(
                target=self._pump_stderr,
                args=(stderr,),
                name="fxapk-session-stderr",
                daemon=True,
            ),
        ]

    def start(self) -> None:
        for reader in self._readers:
            reader.start()

    def _pump_stdout(self, stream: IO[bytes]) -> None:
        terminal_sent = False
        try:
            fd = stream.fileno()
            if sys.platform != "win32":
                os.set_blocking(fd, False)
            pending = bytearray()
            idle = 0.001
            while not self.cancel.is_set():
                chunk = _read_pipe_chunk(fd)
                if chunk is None:
                    self.cancel.wait(idle)
                    idle = min(_QUIESCE_INTERVAL, 2 * idle)
                    continue
                idle = 0.001
                if not chunk:
                    self.stdout_eof.set()
                    if pending:
                        if len(pending) > self._max_line_bytes:
                            self.lines.put(("oversize", None))
                            terminal_sent = True
                            return
                        else:
                            self.lines.put(("line", bytes(pending).rstrip(b"\r")))
                    self.lines.put(("eof", None))
                    terminal_sent = True
                    return
                pending.extend(chunk)
                while True:
                    nl = pending.find(b"\n")
                    if nl < 0:
                        if len(pending) > self._max_line_bytes:
                            self.lines.put(("oversize", None))
                            terminal_sent = True
                            return
                        break
                    line = bytes(pending[:nl]).rstrip(b"\r")
                    del pending[: nl + 1]
                    if len(line) > self._max_line_bytes:
                        self.lines.put(("oversize", None))
                        terminal_sent = True
                        return
                    self.lines.put(("line", line))
        except Exception as exc:  # noqa: BLE001 - surface pipe failure explicitly to session caller
            self.stdout_read_error.set()
            logger.debug("Owned session stdout reader failed: %s", type(exc).__name__)
            self.lines.put(("error", None))
            terminal_sent = True
        finally:
            if not terminal_sent:
                self.lines.put(("eof", None))
            try:
                stream.close()
            except OSError:
                logger.debug("Ignoring stdout close error on owned session")

    def _pump_stderr(self, stream: IO[bytes]) -> None:
        try:
            fd = stream.fileno()
            if sys.platform != "win32":
                os.set_blocking(fd, False)
            idle = 0.002
            stderr_bytes = 0
            while not self.cancel.is_set():
                drained_any = False
                while not self.cancel.is_set():
                    chunk = _read_pipe_chunk(fd)
                    if chunk is None:
                        break
                    drained_any = True
                    if not chunk:
                        self.stderr_eof.set()
                        return
                    stderr_bytes += len(chunk)
                    with self._stderr_lock:
                        room = self._max_stderr_bytes - len(self._stderr_buf)
                        if room > 0:
                            self._stderr_buf.extend(chunk[:room])
                    if stderr_bytes > self._max_stderr_bytes and not self.stderr_exceeded.is_set():
                        self.stderr_exceeded.set()
                        self.lines.put(("stderr_oversize", None))
                with self._stderr_sync_cond:
                    if self._stderr_sync_ack < self._stderr_sync_req:
                        self._stderr_sync_ack = self._stderr_sync_req
                        self._stderr_sync_cond.notify_all()
                if self.cancel.is_set():
                    return
                if drained_any:
                    idle = 0.002
                self._stderr_wake.wait(idle)
                self._stderr_wake.clear()
                idle = min(_QUIESCE_INTERVAL, 2 * idle)
        except Exception as exc:  # noqa: BLE001 - track stderr drain failure explicitly
            self.stderr_read_error.set()
            logger.debug("Owned session stderr reader stopped: %s", type(exc).__name__)
        finally:
            with self._stderr_sync_cond:
                self._stderr_done = True
                self._stderr_sync_ack = self._stderr_sync_req
                self._stderr_sync_cond.notify_all()
            try:
                stream.close()
            except OSError:
                logger.debug("Ignoring stderr close error on owned session")

    def sync_stderr(self, timeout: float = 0.05) -> None:
        """Flush currently buffered OS stderr pipe bytes into overflow tracking."""
        with self._stderr_sync_cond:
            if self._stderr_done:
                return
            self._stderr_sync_req += 1
            target = self._stderr_sync_req
            self._stderr_wake.set()
            deadline = time.monotonic() + max(0.0, timeout)
            while not self._stderr_done and self._stderr_sync_ack < target:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                self._stderr_sync_cond.wait(timeout=rem)

    def stderr_text(self) -> str:
        with self._stderr_lock:
            return self._stderr_buf.decode("utf-8", errors="replace")

    @property
    def stderr_limit_exceeded(self) -> bool:
        return self.stderr_exceeded.is_set()

    @property
    def stderr_drain_complete(self) -> bool:
        return self.stderr_eof.is_set() and not self.stderr_read_error.is_set()

    @property
    def stderr_drain_error(self) -> bool:
        return self.stderr_read_error.is_set()

    @property
    def stdout_drain_complete(self) -> bool:
        return self.stdout_eof.is_set() and not self.stdout_read_error.is_set()

    @property
    def output_drain_complete(self) -> bool:
        return self.stdout_drain_complete and self.stderr_drain_complete

    def close(self, *, drain_timeout: float = 0.0) -> None:
        if drain_timeout > 0.0:
            self._stderr_wake.set()
            drain_deadline = time.monotonic() + drain_timeout
            for reader in self._readers:
                if reader.ident is not None:
                    reader.join(timeout=max(0.0, drain_deadline - time.monotonic()))
        self.cancel.set()
        self._stderr_wake.set()
        deadline = time.monotonic() + _ROOT_EXIT_GRACE
        for reader, stream in zip(self._readers, self._streams):
            if reader.ident is not None:
                reader.join(timeout=max(0.0, deadline - time.monotonic()))
            else:
                try:
                    stream.close()
                except OSError:
                    logger.debug("Ignoring unstarted session pipe close error")


def _codes(*items: str) -> tuple[str, ...]:
    return tuple(sorted(set(c for c in items if c)))


def _reap_returncode(proc: subprocess.Popen[str], reasons: list[str]) -> int | None:
    """Popen.returncode 只在 poll/wait 之后才有值。管道 EOF、超时强杀和输出上限都要回收真实退出码。

    回收不到时保留 None，并记 process_exit_unverified。超时原因与退出码分开保留，不把已退出进程写成 null。
    """
    if proc.poll() is None:
        try:
            proc.wait(timeout=_ROOT_EXIT_GRACE)
        except subprocess.TimeoutExpired:
            reasons.append("process_exit_unverified")
    return proc.returncode


class _OutputPipes:
    """Separate root exit from pipe EOF. The owner stops the tree before final drain."""

    def __init__(self, stdout: IO[str], stderr: IO[str], out_limit: int | None, err_limit: int | None):
        self.streams = (stdout, stderr)
        self.normalize_newlines = out_limit is None and err_limit is None
        self.buffers = (bytearray(), bytearray())
        self.lock = threading.Lock()
        self.changed = threading.Event()
        self.cancel = threading.Event()
        self.exceeded = threading.Event()
        self.read_failed = threading.Event()
        self.readers = [
            threading.Thread(
                target=self._pump, args=(stream, buf, limit), name=f"fxapk-pipe-{name}", daemon=True,
            )
            for stream, buf, limit, name in (
                (stdout, self.buffers[0], out_limit, "stdout"),
                (stderr, self.buffers[1], err_limit, "stderr"),
            )
        ]

    def _pump(self, stream: IO[str], buf: bytearray, limit: int | None) -> None:
        try:
            fd = stream.fileno()
            if sys.platform != "win32":
                os.set_blocking(fd, False)
            idle = 0.001
            while not self.cancel.is_set():
                block = _read_pipe_chunk(fd)
                if block is None:  # Writer still open, but nothing available.
                    self.cancel.wait(idle)
                    idle = min(_QUIESCE_INTERVAL, 2 * idle)
                    continue
                idle = 0.001
                if not block:
                    break
                with self.lock:
                    room = len(block) if limit is None else max(0, limit - len(buf))
                    buf.extend(block[:room])
                    if room < len(block):
                        self.exceeded.set()
                        break
        except Exception:  # noqa: BLE001 - a reader failure must invalidate the captured output
            self.read_failed.set()
        finally:
            try:
                stream.close()
            except OSError:
                self.read_failed.set()
            finally:
                self.changed.set()

    def start(self) -> None:
        for reader in self.readers:
            reader.start()

    def wait_for_root(self, proc: subprocess.Popen[str], deadline: float) -> bool:
        """True only for a live root exceeding its deadline, never for a held pipe."""
        while any(reader.is_alive() for reader in self.readers):
            if self.exceeded.is_set() or self.read_failed.is_set() or proc.poll() is not None:
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            self.changed.wait(min(_QUIESCE_INTERVAL, remaining))
            self.changed.clear()
        if self.exceeded.is_set() or self.read_failed.is_set():
            return False
        # Both pipes can reach EOF while the command is still finishing.
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            return True
        return False

    def _join(self, budget: float) -> bool:
        deadline = time.monotonic() + budget
        for reader in self.readers:
            if reader.ident is not None:
                reader.join(timeout=max(0.0, deadline - time.monotonic()))
        return not any(reader.is_alive() for reader in self.readers)

    def close(self) -> None:
        self.cancel.set()
        self._join(_ROOT_EXIT_GRACE)
        for reader, stream in zip(self.readers, self.streams):
            if reader.ident is None:  # Thread.start() failed before it owned its pipe.
                stream.close()

    def finish(self, reasons: list[str]) -> tuple[str, str]:
        # Even a handle outside our verified tree cannot strand a blocking read.
        if not self._join(_ROOT_EXIT_GRACE):
            reasons.append("output_drain_unverified")
            self.close()
        if self.read_failed.is_set():
            reasons.append("output_read_failed")
        with self.lock:
            if self.exceeded.is_set():
                reasons.append("output_limit")
            stdout, stderr = (buffer.decode("utf-8", errors="replace") for buffer in self.buffers)
        if self.normalize_newlines:
            # Preserve Popen.communicate(text=True) output for uncapped callers.
            stdout = stdout.replace("\r\n", "\n").replace("\r", "\n")
            stderr = stderr.replace("\r\n", "\n").replace("\r", "\n")
        return stdout, stderr


def _write_gate_input(stream: IO[str], payload: str) -> bool:
    try:
        try:
            stream.write(payload)
        finally:
            stream.close()  # Buffered writes may fail only when flushed here.
    except (OSError, ValueError):
        return False
    return True


def run_owned(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
    memory_bytes: int | None = None,
    max_processes: int | None = None,
    max_stdout_bytes: int | None = None,
    max_stderr_bytes: int | None = None,
) -> OwnedRun:
    """执行 ``cmd``，限时 ``timeout`` 秒，保证进程树被拥有并在结束时整树终止。绝不抛。

    内存和进程数限额是可选的。调用方没要求时，行为与原来的作业终止一致。
    要求了限额但写不进内核对象时，不放行命令。
    """
    extra: dict[str, int] = {}
    if memory_bytes is not None:
        extra["memory_bytes"] = memory_bytes
    if max_processes is not None:
        extra["max_processes"] = max_processes
    if max_stdout_bytes is not None:
        extra["max_stdout_bytes"] = max_stdout_bytes
    if max_stderr_bytes is not None:
        extra["max_stderr_bytes"] = max_stderr_bytes
    try:
        return _run_owned_impl(cmd, timeout=timeout, env=env, **extra)
    except _SpawnFailed as exc:
        logger.exception("[proctree] 启动失败：%s", cmd[:1])
        return OwnedRun(
            returncode=None, stdout="", stderr=safe_exception_text(exc), timed_out=False,
            ownership_complete=False, termination_complete=True,
            forced_tree_kill=False, reason_codes=_codes("spawn_failed"),
        )
    except Exception as exc:  # noqa: BLE001 — 「绝不抛」是契约：未知内部故障也转结局。
        # 走到这里说明 impl 在启动后半路失败：进程可能已存在（Windows 的 KILL_ON_JOB_CLOSE
        # 会在 impl 的 finally 关句柄时兜底清树；POSIX 无此兜底）。fail closed：
        # 所有权与终止都按「未确认」计，绝不宣称受控。
        logger.exception("[proctree] 内部故障（fail closed，按未确认定性）：%s", cmd[:1])
        return OwnedRun(
            returncode=None, stdout="", stderr=safe_exception_text(exc), timed_out=False,
            ownership_complete=False, termination_complete=False,
            forced_tree_kill=False, reason_codes=_codes("internal_error"),
        )


def _drain(proc: subprocess.Popen) -> tuple[str, str]:
    """强杀后排空输出管道（整树已死理应立即 EOF；兜底限时防病态挂起）。"""
    try:
        return proc.communicate(timeout=_DRAIN_BUDGET)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            return proc.communicate(timeout=_DRAIN_BUDGET)
        except subprocess.TimeoutExpired:
            return "", ""


if sys.platform == "win32":
    # -----------------------------------------------------------------------
    # Windows：Job Object + 门进程
    # -----------------------------------------------------------------------
    import ctypes
    import ctypes.wintypes as wintypes
    import msvcrt


    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    # On Python 3.11 os.set_blocking does not yet support Windows pipes.
    _kernel32.PeekNamedPipe.argtypes = (
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    )
    _kernel32.PeekNamedPipe.restype = wintypes.BOOL

    def _read_pipe_chunk(fd: int) -> bytes | None:
        available = wintypes.DWORD()
        if not _kernel32.PeekNamedPipe(
            msvcrt.get_osfhandle(fd), None, 0, None, ctypes.byref(available), None,
        ):
            error = ctypes.get_last_error()
            if error == 109:  # ERROR_BROKEN_PIPE: all writer handles closed
                return b""
            raise ctypes.WinError(error)
        return os.read(fd, min(available.value, 65536)) if available.value else None

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x0008
    _JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x0100
    _JOB_OBJECT_LIMIT_JOB_MEMORY = 0x0200
    _JobObjectExtendedLimitInformation = 9
    _JobObjectBasicAccountingInformation = 1
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001
    _SYNCHRONIZE = 0x100000
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _WAIT_TIMEOUT = 258
    _JobObjectAssociateCompletionPortInformation = 7
    _JOB_OBJECT_MSG_NEW_PROCESS = 6
    _TRACKER_WAKE_KEY = 2  # The private port's real Job notifications use key 1.

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),  # ULONG_PTR（值，不是指针）
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", wintypes.LARGE_INTEGER),
            ("TotalKernelTime", wintypes.LARGE_INTEGER),
            ("ThisPeriodTotalUserTime", wintypes.LARGE_INTEGER),
            ("ThisPeriodTotalKernelTime", wintypes.LARGE_INTEGER),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    class _JOBOBJECT_ASSOCIATE_COMPLETION_PORT(ctypes.Structure):
        _fields_ = [("CompletionKey", wintypes.LPVOID), ("CompletionPort", wintypes.HANDLE)]

    # ★显式声明 WinAPI 原型：不声明时 ctypes 默认按 c_int（32 位）传参/取返回值——
    #   HANDLE 是指针宽度，64 位进程里默认约定属未定义行为（实践上内核句柄虽只用低
    #   32 位，仍不该赌）。声明后 ctypes 负责正确的宽度与符号扩展。
    _kernel32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = (
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD
    )
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.QueryInformationJobObject.argtypes = (
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    _kernel32.QueryInformationJobObject.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CreateIoCompletionPort.argtypes = (
        wintypes.HANDLE, wintypes.HANDLE, ctypes.c_size_t, wintypes.DWORD
    )
    _kernel32.CreateIoCompletionPort.restype = wintypes.HANDLE
    _kernel32.GetQueuedCompletionStatus.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(wintypes.LPVOID), wintypes.DWORD,
    )
    _kernel32.GetQueuedCompletionStatus.restype = wintypes.BOOL
    _post_completion = getattr(_kernel32, "PostQueuedCompletionStatus", None)
    if _post_completion is not None:
        _post_completion.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.c_size_t, wintypes.LPVOID)
        _post_completion.restype = wintypes.BOOL
    _kernel32.IsProcessInJob.argtypes = (
        wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)
    )
    _kernel32.IsProcessInJob.restype = wintypes.BOOL
    _kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD

    def _job_process_counts(job: int) -> tuple[int, int] | None:
        acct = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        if not _kernel32.QueryInformationJobObject(
            job, _JobObjectBasicAccountingInformation,
            ctypes.byref(acct), ctypes.sizeof(acct), None,
        ):
            return None
        return int(acct.ActiveProcesses), int(acct.TotalProcesses)

    class _JobExitTracker:
        """Job 放行前订阅成员；只等待经归属核实的原句柄，绝不按数字 PID 终止进程。

        通知并不保证送达，故成功还必须与 Job 生命周期成员总数对账；缺失按未确认计。
        """

        def __init__(self, job: int) -> None:
            self.job = job
            self.handles: list[int] = []
            self.handle_lock = threading.Lock()
            self.seen = 0
            self.failed = False
            self.lock = threading.Lock()
            self.stop = threading.Event()
            self.changed = threading.Event()
            port = _kernel32.CreateIoCompletionPort(wintypes.HANDLE(-1), None, 0, 1)
            if not port:
                raise ctypes.WinError(ctypes.get_last_error())
            self.port = int(port)
            association = _JOBOBJECT_ASSOCIATE_COMPLETION_PORT(1, self.port)
            if not _kernel32.SetInformationJobObject(
                job, _JobObjectAssociateCompletionPortInformation,
                ctypes.byref(association), ctypes.sizeof(association),
            ):
                error = ctypes.get_last_error()
                _kernel32.CloseHandle(self.port)
                raise ctypes.WinError(error)
            self.thread = threading.Thread(target=self._collect, daemon=True)
            try:
                self.thread.start()
            except Exception:
                _kernel32.CloseHandle(self.port)
                raise

        def _capture(self, pid: int) -> None:
            handle = _kernel32.OpenProcess(
                _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid
            )
            if not handle:
                # ERROR_INVALID_PARAMETER means the notified process object is already gone.
                if ctypes.get_last_error() != 87:
                    self.failed = True
                return
            member = wintypes.BOOL()
            if not _kernel32.IsProcessInJob(handle, self.job, ctypes.byref(member)) or not member.value:
                # A recycled PID or unverified membership cannot become an owned handle.
                _kernel32.CloseHandle(handle)
                self.failed = True
                return
            with self.handle_lock:
                if not self.stop.is_set():
                    self.handles.append(int(handle))
                    return
            _kernel32.CloseHandle(handle)  # Shutdown raced handle acquisition.

        def _collect(self) -> None:
            try:
                while not self.stop.is_set():
                    message = wintypes.DWORD()
                    key = ctypes.c_size_t()
                    pid = wintypes.LPVOID()
                    if not _kernel32.GetQueuedCompletionStatus(
                        self.port, ctypes.byref(message), ctypes.byref(key), ctypes.byref(pid), 50
                    ):
                        if ctypes.get_last_error() == _WAIT_TIMEOUT:
                            continue
                        self.failed = True
                        return
                    if key.value != 1:
                        if (key.value == _TRACKER_WAKE_KEY and message.value == 0
                                and pid.value is None and self.stop.is_set()):
                            return
                        self.failed = True
                        return
                    if message.value == _JOB_OBJECT_MSG_NEW_PROCESS:
                        with self.lock:
                            if self.stop.is_set():
                                return
                            if self.seen >= 4096 or not pid.value:
                                self.failed = True
                                return
                            self._capture(int(pid.value))
                            self.seen += 1
                    self.changed.set()
            except Exception:  # noqa: BLE001 - background failures must invalidate confirmation
                logger.exception("[proctree] Job 成员退出跟踪失败")
                self.failed = True
            finally:
                self.changed.set()

        def wait(self, timeout: float) -> bool:
            deadline = time.monotonic() + max(0.0, timeout)
            while True:
                if not self.lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
                    return False
                try:
                    handles, seen, failed = list(self.handles), self.seen, self.failed
                finally:
                    self.lock.release()
                if failed:
                    return False
                counts = _job_process_counts(self.job)
                if counts is None:
                    return False
                if counts == (0, seen):
                    states = []
                    for handle in handles:
                        state = _kernel32.WaitForSingleObject(handle, 0)
                        if state not in (0, _WAIT_TIMEOUT):
                            logger.error("[proctree] 原进程句柄等待失败：%d", ctypes.get_last_error())
                            return False
                        states.append(state)
                    if all(state == 0 for state in states) and _job_process_counts(self.job) == counts:
                        if not self.lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
                            return False
                        try:
                            return not self.failed and self.seen == seen
                        finally:
                            self.lock.release()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.changed.wait(min(_QUIESCE_INTERVAL, remaining))
                self.changed.clear()

        def close(self, *, wake: bool = False) -> None:
            self.stop.set()
            try:
                # A post is only a wake-up after verification, never an exit receipt.
                try:
                    if wake and _post_completion is not None:
                        if not _post_completion(self.port, 0, _TRACKER_WAKE_KEY, None):
                            logger.debug("Job tracker wake unavailable; polling")
                except Exception:  # noqa: BLE001 - the original 50 ms poll remains active
                    logger.debug("Job tracker wake failed; polling", exc_info=True)
                finally:
                    # Even an interrupted post must join before handles and port are closed.
                    try:
                        self.thread.join(timeout=_ROOT_EXIT_GRACE)
                        if self.thread.is_alive():
                            logger.warning("[proctree] Job exit tracker exceeded its shutdown budget")
                    except RuntimeError:
                        logger.warning("[proctree] Job exit tracker join failed", exc_info=True)
            finally:
                try:
                    # Never wait on the collector's lock around OS process queries.
                    # New handles racing shutdown are closed by the collector itself.
                    with self.handle_lock:
                        handles, self.handles = self.handles, []
                    for handle in handles:
                        _kernel32.CloseHandle(handle)
                finally:
                    _kernel32.CloseHandle(self.port)

    def _create_kill_on_close_job() -> int | None:
        """建 Job 并置 KILL_ON_JOB_CLOSE（父进程崩溃时句柄关闭 → 整树兜底清理）。失败 → None。"""
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            logger.error("[proctree] CreateJobObjectW 失败：%d", ctypes.get_last_error())
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _kernel32.SetInformationJobObject(
            job, _JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info),
        )
        if not ok:
            logger.error(
                "[proctree] SetInformationJobObject 失败：%d", ctypes.get_last_error()
            )
            _kernel32.CloseHandle(job)
            return None
        return job

    def _create_limited_job(memory_bytes: int | None, max_processes: int | None) -> int | None:
        """写入作业内存和活跃进程数硬顶。任一要求的限额写不进去就关掉作业并返回 None。"""
        if memory_bytes is not None and memory_bytes <= 0:
            return None
        if max_processes is not None and max_processes <= 0:
            return None
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            logger.error("[proctree] CreateJobObjectW 失败：%d", ctypes.get_last_error())
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if memory_bytes is not None:
            flags |= _JOB_OBJECT_LIMIT_JOB_MEMORY | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
            info.JobMemoryLimit = memory_bytes
            info.ProcessMemoryLimit = memory_bytes
        if max_processes is not None:
            flags |= _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            info.BasicLimitInformation.ActiveProcessLimit = max_processes
        info.BasicLimitInformation.LimitFlags = flags
        ok = _kernel32.SetInformationJobObject(
            job, _JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info),
        )
        if not ok:
            logger.error(
                "[proctree] 作业限额 SetInformationJobObject 失败：%d",
                ctypes.get_last_error(),
            )
            _kernel32.CloseHandle(job)
            return None
        return job

    def _peak_job_memory(job: int) -> int | None:
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ok = _kernel32.QueryInformationJobObject(
            job, _JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info), None,
        )
        if not ok:
            return None
        return int(info.PeakJobMemoryUsed)

    def _assign_pid_to_job(job: int, pid: int) -> bool:
        hproc = _kernel32.OpenProcess(
            _PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid
        )
        if not hproc:
            logger.error("[proctree] OpenProcess(%d) 失败：%d", pid, ctypes.get_last_error())
            return False
        try:
            if not _kernel32.AssignProcessToJobObject(job, hproc):
                logger.error(
                    "[proctree] AssignProcessToJobObject 失败：%d", ctypes.get_last_error()
                )
                return False
            return True
        finally:
            _kernel32.CloseHandle(hproc)

    def _job_active_processes(job: int) -> int | None:
        acct = _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        ok = _kernel32.QueryInformationJobObject(
            job, _JobObjectBasicAccountingInformation,
            ctypes.byref(acct), ctypes.sizeof(acct), None,
        )
        if not ok:
            logger.error(
                "[proctree] QueryInformationJobObject 失败：%d", ctypes.get_last_error()
            )
            return None
        return int(acct.ActiveProcesses)

    def _job_wait_quiesce(job: int) -> bool:
        """轮询 Job 计数直到 ActiveProcesses==0；查询失败按「未确认」计（fail closed）。"""
        deadline = time.monotonic() + _QUIESCE_BUDGET
        while time.monotonic() < deadline:
            active = _job_active_processes(job)
            if active == 0:
                return True
            time.sleep(_QUIESCE_INTERVAL)
        return _job_active_processes(job) == 0

    def _job_active_after_grace(job: int) -> int | None:
        """root 退出后读 Job 活跃数：宽限内轮询，归零即干净退出；宽限后仍 >0 才算脱管。"""
        deadline = time.monotonic() + _ROOT_EXIT_GRACE
        while True:
            active = _job_active_processes(job)
            if active == 0 or active is None or time.monotonic() >= deadline:
                return active
            time.sleep(_QUIESCE_INTERVAL)

    def _run_owned_impl(
        cmd: list[str],
        *,
        timeout: float,
        env: dict[str, str] | None,
        memory_bytes: int | None = None,
        max_processes: int | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> OwnedRun:
        if sys.platform != "win32":
            raise OwnedSessionError("internal_error", "Windows session start invoked on non-Windows")
        limited = memory_bytes is not None or max_processes is not None
        if limited:
            job = _create_limited_job(memory_bytes, max_processes)
            if job is None:
                reason = "memory_limit_unavailable" if memory_bytes is not None else "job_assignment_failed"
                return OwnedRun(
                    returncode=None, stdout="", stderr="", timed_out=False,
                    ownership_complete=False, termination_complete=True,
                    forced_tree_kill=False, reason_codes=_codes(reason),
                )
        else:
            job = _create_kill_on_close_job()
        tracker: _JobExitTracker | None = None
        if job is not None:
            try:
                tracker = _JobExitTracker(job)
            except Exception:  # noqa: BLE001 - fail closed before releasing any command
                logger.exception("[proctree] 无法建立 Job 成员退出跟踪")
        # ★门进程必须用 base 解释器，不能用 sys.executable：uv 建的 venv 里
        #   Scripts\python.exe 是 trampoline 启动器——真解释器是它的**子进程**，而
        #   AssignProcessToJobObject 不追溯已存在的子进程。用 trampoline 起门时，
        #   「assign trampoline」与「trampoline spawn 真解释器」存在竞态：输了则真门
        #   及其整棵后代树都在 Job 外，所有权静默失守（本机实测 Popen.pid ≠ 门内
        #   os.getpid()）。base 解释器的 exe 就是解释器本体，Popen.pid 即门自身，
        #   assign 后才写命令的无竞态保证重新成立。门只用 stdlib，不需要 venv site。
        gate_exe = getattr(sys, "_base_executable", None) or sys.executable
        gate_cmd = [gate_exe, "-I", "-c", _GATE_SOURCE]
        try:
            proc = subprocess.Popen(
                gate_cmd, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                text=True, encoding="utf-8", errors="replace",
            )
        except OSError as exc:
            # 只有门进程 Popen 本身失败才是 spawn_failed；启动后的 OSError 必须走
            # internal_error，不能在清理未确认时伪造 termination_complete=True。
            if job is not None:
                try:
                    if tracker is not None:
                        tracker.close()
                finally:
                    _kernel32.CloseHandle(job)
            raise _SpawnFailed(safe_exception_text(exc)) from exc
        except Exception:
            # 门进程都没起来：先归还 Job 句柄再交由 run_owned 保守定性，
            # 不留无主内核对象。只有上面的 Popen OSError 才明确属于 spawn_failed。
            if job is not None:
                try:
                    if tracker is not None:
                        tracker.close()
                finally:
                    _kernel32.CloseHandle(job)
            raise
        assert proc.stdin is not None
        timed_out = False
        forced = False
        owned = False
        capture: _OutputPipes | None = None
        reasons: list[str] = []
        wake_verified = False
        try:
            if job is not None and tracker is not None and _assign_pid_to_job(job, proc.pid):
                owned = True
            if not owned:
                # fail closed：门未入 Job 就不放行命令。关 stdin → 门读到 EOF 自退，
                # 不产生任何子进程；本次执行按 job_assignment_failed 定性。
                reasons.append("job_assignment_failed")
                if job is not None and tracker is None:
                    reasons.append("exit_tracking_unavailable")
                proc.stdin.close()
                stdout, stderr = _drain(proc)
                return OwnedRun(
                    returncode=None, stdout=stdout, stderr=stderr, timed_out=False,
                    ownership_complete=False, termination_complete=True,
                    forced_tree_kill=False, reason_codes=_codes(*reasons),
                )
            assert job is not None  # owned=True 蕴含 job 建立成功
            assert proc.stdout is not None and proc.stderr is not None
            capture = _OutputPipes(proc.stdout, proc.stderr, max_stdout_bytes, max_stderr_bytes)
            deadline = time.monotonic() + timeout
            capture.start()
            gate_payload: object = (
                {"cmd": cmd, "executable": child_exe, "launcher": cmd[0]}
                if (child_exe := _resolve_child_executable(cmd)) is not None
                else cmd
            )
            sent = _write_gate_input(proc.stdin, json.dumps(gate_payload, ensure_ascii=False) + "\n")
            if not sent:
                reasons.append("gate_input_failed")
            timed_out = sent and capture.wait_for_root(proc, deadline)
            if timed_out:
                reasons.append("timeout")
            if not sent or timed_out or capture.exceeded.is_set() or capture.read_failed.is_set():
                _kernel32.TerminateJobObject(job, 1)
            else:
                # 门（含其子命令）已退出：宽限后 Job 计数仍 >0 说明有脱管后代 → 强杀整树。
                active = _job_active_after_grace(job)
                if active is None:
                    reasons.append("tree_state_unverified")
                elif active > 0:
                    forced = True
                    reasons.append("descendants_after_root_exit")
                    _kernel32.TerminateJobObject(job, 1)
            cleanup_started = time.monotonic()
            terminated = _job_wait_quiesce(job)
            assert tracker is not None
            # Job 归零不代表原进程对象已 signal；两阶段共用原有确认预算。
            exits_confirmed = tracker.wait(_QUIESCE_BUDGET - (time.monotonic() - cleanup_started))
            terminated = terminated and exits_confirmed
            if not exits_confirmed:
                reasons.append("process_exit_unverified")
            if not terminated:
                reasons.append("survivors_after_kill")
            # 超时路径此前把 returncode 强制写成 None，正常退出码和被强杀的真实退出码都消失。
            stdout, stderr = capture.finish(reasons)
            returncode = _reap_returncode(proc, reasons)
            if not sent and returncode == _GATE_ABORT_EXIT:
                # 完整非空 JSON 已写入时，250 也是合法的工具失败码。
                reasons.append("gate_aborted")
                returncode = None
            result = OwnedRun(
                returncode=returncode, stdout=stdout, stderr=stderr,
                timed_out=timed_out, ownership_complete=owned,
                termination_complete=terminated, forced_tree_kill=forced,
                reason_codes=_codes(*reasons),
                peak_memory_bytes=_peak_job_memory(job),
                memory_limit_enforced=memory_bytes is not None and owned,
                process_limit_enforced=max_processes is not None and owned,
            )
            wake_verified = (
                owned and terminated and returncode == 0 and not timed_out and not forced and not reasons
            )
            return result
        finally:
            try:
                if job is not None:
                    try:
                        if tracker is not None:
                            tracker.close(wake=wake_verified)
                    finally:
                        _kernel32.CloseHandle(job)  # KILL_ON_JOB_CLOSE
            finally:
                if capture is not None:
                    capture.close()

else:
    # -----------------------------------------------------------------------
    # POSIX：新进程组 + killpg
    # -----------------------------------------------------------------------
    import signal
    import uuid

    def _read_pipe_chunk(fd: int) -> bytes | None:
        try:
            return os.read(fd, 65536)
        except BlockingIOError:
            return None

    _POSIX_TOKEN_ENV = "_FXAPK_OWNED_POSIX_TOKENS"
    _POSIX_TOKENS: dict[int, str] = {}
    _POSIX_STARTED: dict[int, float] = {}
    _POSIX_UNVERIFIED: set[int] = set()

    class _PosixScan:
        """Per-invocation state. Membership is not inferred from an unreadable process."""

        def __init__(self) -> None:
            self.pending: set[tuple[int, float]] = set()
            self.known: set[tuple[int, float]] = set()
            self.hard_failure = False
            self.warned = False
            self.deferred: tuple[str, str] | None = None

    _POSIX_SCANS: dict[int, _PosixScan] = {}
    _IDENTITY_CAP = 4096

    def _posix_mark_unverified(
        pgid: int, stage: str, *, diagnostic: tuple[str, str] | None = None, retryable: bool = False,
    ) -> None:
        scan = _POSIX_SCANS.get(pgid)
        already_warned = pgid in _POSIX_UNVERIFIED if scan is None else scan.warned
        _POSIX_UNVERIFIED.add(pgid)
        if scan is not None:
            if retryable:
                if scan.deferred is None:
                    scan.deferred = diagnostic
                return  # Ordinary churn must not log a definitive failure.
            scan.hard_failure = True
        if already_warned:
            return
        if scan is not None:
            scan.warned = True
        # CI captures warnings with a plain formatter. The caller supplies only
        # fixed categories, never process identities or exception text.
        if diagnostic is None:
            logger.warning("POSIX tree verification unavailable: stage=%s", stage)
        else:
            probe, error = diagnostic
            logger.warning(
                "POSIX tree verification unavailable: stage=%s probe=%s error=%s",
                stage, probe, error, extra={"posix_probe": probe, "posix_error": error},
            )

    def _posix_remember_owner(pgid: int, scan: _PosixScan, identity: tuple[int, float]) -> None:
        if identity in scan.known or len(scan.known) < _IDENTITY_CAP:
            scan.known.add(identity)
        else:
            _posix_mark_unverified(pgid, "ownership_scan")

    def _posix_owned_processes(pgid: int):
        """Keep Process identities when signaling; never expose environment contents."""
        import psutil

        token = _POSIX_TOKENS.get(pgid)
        scan = _POSIX_SCANS.get(pgid)
        for proc in psutil.process_iter(["pid"]):
            if proc.pid == os.getpid():
                continue
            if scan is not None and sys.platform == "linux":
                # process_iter may cache a Process across PID reuse. Only a
                # freshly bound handle can supply a verified identity.
                try:
                    proc = psutil.Process(proc.pid)
                except (psutil.NoSuchProcess, ProcessLookupError):
                    proc = None  # The enumerated PID no longer identifies a live candidate.
                except (psutil.AccessDenied, PermissionError):
                    _posix_mark_unverified(pgid, "ownership_scan")
                    continue
                if proc is None:
                    continue
            probe = "status"
            try:
                if proc.status() == psutil.STATUS_ZOMBIE:
                    continue
                probe = "getpgid"
                owned = os.getpgid(proc.pid) == pgid
                if not owned and token and sys.platform == "linux":
                    probe = "uids"
                    if proc.uids().real == os.getuid():
                        probe = "environ"
                        owned = token in proc.environ().get(_POSIX_TOKEN_ENV, "").split(",")
                if owned:
                    if scan is not None and sys.platform == "linux":
                        probe = "create_time"
                        identity = (proc.pid, proc.create_time())
                        _posix_remember_owner(pgid, scan, identity)
                    yield proc
            except (psutil.NoSuchProcess, ProcessLookupError):
                continue
            except (psutil.AccessDenied, PermissionError) as denied:
                created = None
                try:
                    if sys.platform == "linux" and proc.uids().real != os.getuid():
                        continue
                    created = proc.create_time()
                    if created < _POSIX_STARTED.get(pgid, 0.0):
                        continue  # Predates this invocation; cannot be its descendant.
                except psutil.NoSuchProcess:
                    continue
                except ProcessLookupError:
                    logger.debug("POSIX tree candidate disappeared during ownership identity check")
                    continue
                except psutil.AccessDenied:
                    pass
                except PermissionError:
                    created = None  # No identity proof: the verification failure is not retryable.
                try:
                    confirmed_terminal = proc.status() == psutil.STATUS_ZOMBIE
                except (psutil.NoSuchProcess, ProcessLookupError):
                    confirmed_terminal = True
                except (psutil.AccessDenied, PermissionError):
                    confirmed_terminal = False
                if not confirmed_terminal:
                    error = "PermissionError" if issubclass(type(denied), PermissionError) else "AccessDenied"
                    # Only an out-of-group same-UID environ read is ambiguous.
                    # Unknown identity, group or signal failures remain hard failures.
                    retryable = False
                    if scan is not None and probe == "environ" and created is not None:
                        identity = (proc.pid, created)
                        if identity in scan.pending or len(scan.pending) < _IDENTITY_CAP:
                            scan.pending.add(identity)
                            retryable = True
                    _posix_mark_unverified(
                        pgid, "ownership_scan", diagnostic=(probe, error), retryable=retryable,
                    )

    def _posix_group_pids(pgid: int) -> list[int]:
        """已知仍存活的受控成员；读权限缺口另记，不能当成无后代。"""
        return [proc.pid for proc in _posix_owned_processes(pgid)]

    def _posix_kill_group(pgid: int) -> None:
        import psutil

        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass  # 组已空/权限异常 → 交由下方存活验证定性，不在这里掩盖
        deadline = time.monotonic() + _QUIESCE_BUDGET
        while True:
            owned = list(_posix_owned_processes(pgid))
            for proc in owned:
                try:
                    proc.kill()  # psutil verifies the saved process creation identity.
                except psutil.NoSuchProcess:
                    pass
                except psutil.AccessDenied:
                    _posix_mark_unverified(pgid, "individual_signal")
            if not owned or time.monotonic() >= deadline:
                break
            time.sleep(_QUIESCE_INTERVAL)

    def _posix_retry_candidates(pgid: int, scan: _PosixScan) -> None:
        import psutil

        token = _POSIX_TOKENS[pgid]
        for identity in tuple(scan.pending):
            pid, _ = identity
            try:
                # Fresh constructor, not process_iter's PID cache. Resolve the
                # original entry only when the current identity is ruled out.
                proc = psutil.Process(pid)
                current = (pid, proc.create_time())
                if proc.status() != psutil.STATUS_ZOMBIE:
                    if current in scan.known or os.getpgid(pid) == pgid:
                        _posix_remember_owner(pgid, scan, current)
                        continue
                    # Apply the ordinary UID filter to a replacement only.
                    # A UID change in the original candidate is not proof that
                    # it was unrelated when it first became unreadable.
                    unrelated_uid = current != identity and proc.uids().real != os.getuid()
                    if (
                        (not unrelated_uid and token in proc.environ().get(_POSIX_TOKEN_ENV, "").split(","))
                        or os.getpgid(pid) == pgid  # Recheck after UID/environ was read.
                    ):
                        _posix_remember_owner(pgid, scan, current)
                        continue
                # Reconfirm the observed identity after status/UID/environ reads.
                if proc.is_running():
                    scan.pending.remove(identity)
            except (psutil.NoSuchProcess, ProcessLookupError):
                scan.pending.remove(identity)
            except (psutil.AccessDenied, PermissionError):
                # A read failure is not resolution; keep the existing diagnostic deferred.
                _posix_mark_unverified(pgid, "ownership_scan", retryable=True)
        if not scan.pending and not scan.hard_failure:
            _POSIX_UNVERIFIED.discard(pgid)
            scan.deferred = None

    def _posix_wait_quiesce(pgid: int) -> bool:
        deadline = time.monotonic() + _QUIESCE_BUDGET
        scan = _POSIX_SCANS.get(pgid)
        while True:
            if scan is not None and scan.pending:
                _posix_retry_candidates(pgid, scan)
            owned = _posix_group_pids(pgid)
            verified = pgid not in _POSIX_UNVERIFIED
            if not owned and (verified or scan is None or scan.hard_failure):
                return verified
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if scan is not None and scan.pending:
                    _posix_mark_unverified(pgid, "ownership_scan", diagnostic=scan.deferred)
                return False
            time.sleep(min(remaining, _QUIESCE_INTERVAL))

    def _posix_pids_after_grace(pgid: int) -> list[int]:
        """root 退出后查组内存活：宽限内轮询（孙进程被 init 收养后的收割是异步的，
        立查会把待收割僵尸误判成脱管后代）；宽限后仍非空才算真脱管。"""
        deadline = time.monotonic() + _ROOT_EXIT_GRACE
        while True:
            pids = _posix_group_pids(pgid)
            if not pids or time.monotonic() >= deadline:
                return pids
            time.sleep(_QUIESCE_INTERVAL)

    def _run_owned_impl(
        cmd: list[str],
        *,
        timeout: float,
        env: dict[str, str] | None,
        memory_bytes: int | None = None,
        max_processes: int | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> OwnedRun:
        # RLIMIT_NPROC 是用户级而不是这棵进程树的硬顶，不能拿来冒充进程数限额。
        # 内存用 RLIMIT_AS。macOS 上 RLIMIT_AS 不生效、preexec 内 setrlimit 必败 → 不 spawn，
        # 直接 fail-closed 回 memory_limit_unavailable。本机没有 Linux 实跑，这条路径保持未验证。
        if memory_bytes is not None and sys.platform == "darwin":
            return OwnedRun(
                returncode=None, stdout="", stderr="", timed_out=False,
                ownership_complete=False, termination_complete=True,
                forced_tree_kill=False, reason_codes=_codes("memory_limit_unavailable"),
            )
        preexec: Callable[[], None] | None = None
        if memory_bytes is not None:
            try:
                import resource
                if memory_bytes <= 0 or not hasattr(resource, "RLIMIT_AS"):
                    raise OSError("memory limit unavailable")
            except Exception:
                return OwnedRun(
                    returncode=None, stdout="", stderr="", timed_out=False,
                    ownership_complete=False, termination_complete=True,
                    forced_tree_kill=False, reason_codes=_codes("memory_limit_unavailable"),
                )
            limit_bytes = memory_bytes

            def _limit_address_space() -> None:
                import resource
                resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, limit_bytes))

            preexec = _limit_address_space

        token = uuid.uuid4().hex
        inherited = os.environ.get(_POSIX_TOKEN_ENV, "").split(",")
        inherited = [value for value in inherited if len(value) == 32 and all(c in "0123456789abcdef" for c in value)]
        if len(inherited) >= 64:
            return OwnedRun(None, "", "", False, False, True, False, _codes("process_nesting_budget"))
        child_env = dict(os.environ if env is None else env)
        child_env[_POSIX_TOKEN_ENV] = ",".join([*inherited, token])
        # Account for process-clock resolution; never dismiss a newly created process.
        started_before_spawn = time.time() - 1.0
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env,
                start_new_session=True, text=True, encoding="utf-8", errors="replace",
                preexec_fn=preexec,
            )
        except subprocess.SubprocessError:
            return OwnedRun(
                returncode=None, stdout="", stderr="", timed_out=False,
                ownership_complete=False, termination_complete=True,
                forced_tree_kill=False, reason_codes=_codes("memory_limit_unavailable"),
            )
        except OSError as exc:
            raise _SpawnFailed(safe_exception_text(exc)) from exc
        pgid = proc.pid  # setsid 后组长即子进程自身
        _POSIX_TOKENS[pgid] = token
        _POSIX_STARTED[pgid] = started_before_spawn
        _POSIX_SCANS[pgid] = _PosixScan()
        timed_out = False
        forced = False
        reasons: list[str] = []
        completed = False
        capture: _OutputPipes | None = None
        try:
            assert proc.stdout is not None and proc.stderr is not None
            capture = _OutputPipes(proc.stdout, proc.stderr, max_stdout_bytes, max_stderr_bytes)
            deadline = time.monotonic() + timeout
            capture.start()
            timed_out = capture.wait_for_root(proc, deadline)
            if timed_out:
                reasons.append("timeout")
            if timed_out or capture.exceeded.is_set() or capture.read_failed.is_set():
                _posix_kill_group(pgid)
            else:
                # 根已退出：宽限后仍有脱管后代才强杀整组，该次运行不算完整覆盖。
                if _posix_pids_after_grace(pgid):
                    forced = True
                    reasons.append("descendants_after_root_exit")
                    _posix_kill_group(pgid)
            terminated = _posix_wait_quiesce(pgid)
            if not terminated:
                reasons.append("tree_state_unverified" if pgid in _POSIX_UNVERIFIED else "survivors_after_kill")
            stdout, stderr = capture.finish(reasons)
            result = OwnedRun(
                returncode=_reap_returncode(proc, reasons),
                stdout=stdout, stderr=stderr, timed_out=timed_out,
                ownership_complete=True, termination_complete=terminated,
                forced_tree_kill=forced, reason_codes=_codes(*reasons),
                memory_limit_enforced=memory_bytes is not None,
                process_limit_enforced=False,
            )
            completed = True
            return result
        finally:
            if not completed:
                # Popen/setsid 已成功后，communicate、drain 或进程枚举仍可能抛出未知异常。
                # 此时外层会返回 internal_error；先在仍持有 pgid 时 best-effort 整组强杀并
                # reap 直接子进程，不能让错误转换本身制造孤儿 Java。
                try:
                    _posix_kill_group(pgid)
                except Exception:  # noqa: BLE001 - 清理不能遮蔽原始内部故障
                    logger.exception("[proctree] POSIX 异常收口 killpg 失败：pgid=%s", pgid)
                try:
                    proc.wait(timeout=_DRAIN_BUDGET)
                except Exception:  # noqa: BLE001 - 外层保留原始 internal_error
                    logger.exception("[proctree] POSIX 异常收口 reap 失败：pgid=%s", pgid)
            if capture is not None:
                capture.close()
            _POSIX_TOKENS.pop(pgid, None)
            _POSIX_STARTED.pop(pgid, None)
            _POSIX_SCANS.pop(pgid, None)
            _POSIX_UNVERIFIED.discard(pgid)


def _finalize_owned_session_state(cleanup: Callable[[], object]) -> None:
    try:
        cleanup()
    except Exception:  # noqa: BLE001 - finalizer must never raise
        logger.debug("Ignoring owned session finalizer cleanup error", exc_info=True)


class OwnedProcessSession:
    """Persistent, Job-Object/process-group owned interactive worker session."""

    def __init__(
        self,
        *,
        proc: subprocess.Popen[bytes],
        pipes: _SessionPipes,
        memory_bytes: int | None,
        ownership_complete: bool,
        memory_limit_enforced: bool,
        process_limit_enforced: bool,
        job: int | None = None,
        tracker: Any = None,
        pgid: int | None = None,
    ) -> None:
        self._proc = proc
        self._pipes = pipes
        self._memory_bytes = memory_bytes
        self.ownership_complete = ownership_complete
        self.memory_limit_enforced = memory_limit_enforced
        self.process_limit_enforced = process_limit_enforced
        self.termination_complete = False
        self._job = job
        self._tracker = tracker
        self._pgid = pgid
        self._lock = threading.Lock()
        self._closed = False
        # Capture only low-level cleanup references in finalizer (never self).
        state: dict[str, Any] = {
            "closed": False,
            "proc": proc,
            "pipes": pipes,
            "job": job,
            "tracker": tracker,
            "pgid": pgid,
        }
        self._state = state
        weakref.finalize(self, _finalize_owned_session_state, lambda s=state: _force_reap_session_state(s))

    @classmethod
    def start(
        cls,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        memory_bytes: int | None = None,
        max_processes: int | None = 2,
        max_line_bytes: int = 64 * 1024,
        max_stderr_bytes: int = 64 * 1024,
    ) -> OwnedProcessSession:
        if sys.platform == "win32":
            return cls._start_windows(
                cmd,
                env=env,
                memory_bytes=memory_bytes,
                max_processes=max_processes,
                max_line_bytes=max_line_bytes,
                max_stderr_bytes=max_stderr_bytes,
            )
        return cls._start_posix(
            cmd,
            env=env,
            memory_bytes=memory_bytes,
            max_line_bytes=max_line_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    @classmethod
    def _start_windows(
        cls,
        cmd: list[str],
        *,
        env: dict[str, str] | None,
        memory_bytes: int | None,
        max_processes: int | None,
        max_line_bytes: int,
        max_stderr_bytes: int,
    ) -> OwnedProcessSession:
        if sys.platform != "win32":
            raise OwnedSessionError("internal_error", "Windows session start invoked on non-Windows")
        limited = memory_bytes is not None or max_processes is not None
        if limited:
            job = _create_limited_job(memory_bytes, max_processes)
            if job is None:
                reason = (
                    "memory_limit_unavailable"
                    if memory_bytes is not None
                    else "job_assignment_failed"
                )
                raise OwnedSessionError(reason, "Windows Job Object limit setup failed")
        else:
            job = _create_kill_on_close_job()
            if job is None:
                raise OwnedSessionError("job_assignment_failed", "Windows Job Object creation failed")

        tracker: Any = None
        try:
            tracker = _JobExitTracker(job)
        except Exception as exc:  # noqa: BLE001 - fail closed before spawning any process
            _kernel32.CloseHandle(job)
            raise OwnedSessionError("job_assignment_failed", safe_exception_text(exc)) from exc

        gate_exe = getattr(sys, "_base_executable", None) or sys.executable
        gate_cmd = [gate_exe, "-I", "-c", _SESSION_GATE_SOURCE]
        try:
            proc = subprocess.Popen(
                gate_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
        except OSError as exc:
            try:
                tracker.close()
            finally:
                _kernel32.CloseHandle(job)
            raise OwnedSessionError("spawn_failed", safe_exception_text(exc)) from exc

        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        if not _assign_pid_to_job(job, proc.pid):
            try:
                proc.stdin.close()
            except OSError:
                logger.debug("Ignoring stdin close error after failed job assignment")
            try:
                proc.wait(timeout=_ROOT_EXIT_GRACE)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=_ROOT_EXIT_GRACE)
                except subprocess.TimeoutExpired:
                    logger.debug("Gate process did not exit after failed job assignment")
            try:
                tracker.close()
            finally:
                _kernel32.CloseHandle(job)
            raise OwnedSessionError("job_assignment_failed", "AssignProcessToJobObject failed")

        pipes = _SessionPipes(
            proc.stdout,
            proc.stderr,
            max_line_bytes=max_line_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )
        pipes.start()

        session = cls(
            proc=proc,
            pipes=pipes,
            memory_bytes=memory_bytes,
            ownership_complete=True,
            memory_limit_enforced=memory_bytes is not None,
            process_limit_enforced=max_processes is not None,
            job=job,
            tracker=tracker,
        )
        child_exe = _resolve_child_executable(cmd)
        gate_spec: dict[str, Any] = (
            {"cmd": cmd, "executable": child_exe, "launcher": cmd[0]}
            if child_exe is not None
            else {"cmd": cmd, "executable": None}
        )
        try:
            payload = (json.dumps(gate_spec, ensure_ascii=False) + "\n").encode("utf-8")
            proc.stdin.write(payload)
            proc.stdin.flush()
        except OSError as exc:
            session.kill_and_reap()
            raise OwnedSessionError("spawn_failed", safe_exception_text(exc)) from exc
        return session

    @classmethod
    def _start_posix(
        cls,
        cmd: list[str],
        *,
        env: dict[str, str] | None,
        memory_bytes: int | None,
        max_line_bytes: int,
        max_stderr_bytes: int,
    ) -> OwnedProcessSession:
        if sys.platform == "win32":
            raise OwnedSessionError("internal_error", "POSIX session start invoked on Windows")
        if memory_bytes is not None and sys.platform == "darwin":
            raise OwnedSessionError("memory_limit_unavailable", "macOS RLIMIT_AS unavailable")
        preexec: Callable[[], None] | None = None
        if memory_bytes is not None:
            try:
                import resource

                if memory_bytes <= 0 or not hasattr(resource, "RLIMIT_AS"):
                    raise OSError("memory limit unavailable")
            except Exception as exc:
                raise OwnedSessionError("memory_limit_unavailable", safe_exception_text(exc)) from exc
            limit_bytes = memory_bytes

            def _limit_as() -> None:
                import resource

                resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, limit_bytes))

            preexec = _limit_as

        token = uuid.uuid4().hex
        inherited = os.environ.get(_POSIX_TOKEN_ENV, "").split(",")
        inherited = [
            v for v in inherited if len(v) == 32 and all(c in "0123456789abcdef" for c in v)
        ]
        if len(inherited) >= 64:
            raise OwnedSessionError("process_nesting_budget", "POSIX nesting budget exceeded")
        child_env = dict(os.environ if env is None else env)
        child_env[_POSIX_TOKEN_ENV] = ",".join([*inherited, token])
        started_before = time.time() - 1.0
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                start_new_session=True,
                preexec_fn=preexec,
            )
        except subprocess.SubprocessError as exc:
            raise OwnedSessionError("memory_limit_unavailable", safe_exception_text(exc)) from exc
        except OSError as exc:
            raise OwnedSessionError("spawn_failed", safe_exception_text(exc)) from exc

        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        pgid = proc.pid
        _POSIX_TOKENS[pgid] = token
        _POSIX_STARTED[pgid] = started_before
        _POSIX_SCANS[pgid] = _PosixScan()
        pipes = _SessionPipes(
            proc.stdout,
            proc.stderr,
            max_line_bytes=max_line_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )
        pipes.start()
        return cls(
            proc=proc,
            pipes=pipes,
            memory_bytes=memory_bytes,
            ownership_complete=True,
            memory_limit_enforced=memory_bytes is not None,
            process_limit_enforced=False,
            pgid=pgid,
        )

    @property
    def closed(self) -> bool:
        return self._closed

    def is_alive(self) -> bool:
        return not self._closed and self.poll() is None

    def poll(self) -> int | None:
        return self._proc.poll()

    def send_line(self, payload: bytes) -> None:
        if self._closed or self._proc.stdin is None:
            raise OSError("OwnedProcessSession is closed")
        self._proc.stdin.write(payload)
        self._proc.stdin.flush()

    def recv_line(self, timeout: float) -> tuple[str, bytes | None]:
        if self._closed and self._pipes.lines.empty():
            return ("eof", None)
        try:
            return self._pipes.lines.get(timeout=max(0.0, timeout))
        except queue.Empty:
            return ("timeout", None)

    def detect_oom(self) -> bool:
        rc = self._proc.poll()
        if rc is None:
            try:
                rc = self._proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                logger.debug("Owned session still running during OOM probe")
                rc = None
        if sys.platform == "win32":
            if rc in (0xC0000017, -1073741801, 0xC00000FD, -1073741571):
                return True
            if self._job is not None and self._memory_bytes is not None and rc not in (None, 0):
                peak = _peak_job_memory(self._job)
                if peak is not None and peak >= int(self._memory_bytes * 0.90):
                    return True
            return False
        return rc not in (None, 0) and "MemoryError" in self.stderr_text()

    def stderr_text(self) -> str:
        return self._pipes.stderr_text()

    @property
    def stderr_limit_exceeded(self) -> bool:
        return self._pipes.stderr_limit_exceeded

    @property
    def stderr_drain_complete(self) -> bool:
        return self._pipes.stderr_drain_complete

    @property
    def stderr_drain_error(self) -> bool:
        return self._pipes.stderr_drain_error

    @property
    def stdout_drain_complete(self) -> bool:
        return self._pipes.stdout_drain_complete

    @property
    def output_drain_complete(self) -> bool:
        return self._pipes.output_drain_complete

    def sync_stderr(self, timeout: float = 0.05) -> None:
        self._pipes.sync_stderr(timeout=timeout)

    def close_graceful(self, timeout: float = 2.0) -> bool:
        close_deadline = time.monotonic() + max(0.0, timeout)
        with self._lock:
            if self._closed:
                return self.termination_complete
            stdin_closed = True
            if self._proc.stdin is not None:
                stdin_closed = _close_stream_bounded(
                    self._proc.stdin, timeout=min(0.25, max(0.05, timeout))
                )
            exited = False
            if stdin_closed:
                try:
                    self._proc.wait(timeout=max(0.0, close_deadline - time.monotonic()))
                    exited = True
                except subprocess.TimeoutExpired:
                    logger.debug(
                        "Owned session did not exit within graceful timeout; forcing tree kill"
                    )

            if exited:
                drain_budget = min(_ROOT_EXIT_GRACE, max(0.2, close_deadline - time.monotonic()))
                if sys.platform == "win32":
                    assert self._job is not None and self._tracker is not None
                    active = _job_active_after_grace(self._job)
                    if active == 0 and self._tracker.wait(_ROOT_EXIT_GRACE):
                        self._closed = True
                        self._state["closed"] = True
                        self.termination_complete = True
                        try:
                            try:
                                self._tracker.close(wake=True)
                            finally:
                                _kernel32.CloseHandle(self._job)
                        finally:
                            self._job = None
                            self._tracker = None
                            self._state["job"] = None
                            self._state["tracker"] = None
                            self._pipes.close(drain_timeout=drain_budget)
                        return True
                else:
                    assert self._pgid is not None
                    if not _posix_pids_after_grace(self._pgid) and _posix_wait_quiesce(self._pgid):
                        self._closed = True
                        self._state["closed"] = True
                        self.termination_complete = True
                        _POSIX_TOKENS.pop(self._pgid, None)
                        _POSIX_STARTED.pop(self._pgid, None)
                        _POSIX_SCANS.pop(self._pgid, None)
                        _POSIX_UNVERIFIED.discard(self._pgid)
                        self._pgid = None
                        self._state["pgid"] = None
                        self._pipes.close(drain_timeout=drain_budget)
                        return True
        return self.kill_and_reap()

    def kill_and_reap(self) -> bool:
        with self._lock:
            if self._closed:
                return self.termination_complete
            self._closed = True
            self._state["closed"] = True
            self.termination_complete = _force_reap_session_state(self._state)
            self._job = None
            self._tracker = None
            self._pgid = None
            return self.termination_complete


def _close_stream_bounded(stream: Any, *, timeout: float = 0.5) -> bool:
    """Close *stream* without blocking forever if a writer thread holds its lock."""
    def _closer() -> None:
        try:
            stream.close()
        except (OSError, ValueError):
            logger.debug("Ignoring stream close error during session teardown")

    worker = threading.Thread(target=_closer, name="fxapk-session-close-stdin", daemon=True)
    worker.start()
    worker.join(timeout=max(0.01, timeout))
    return not worker.is_alive()


def _force_reap_session_state(state: dict[str, Any]) -> bool:
    if state.get("reaped"):
        return bool(state.get("termination_complete", False))
    state["reaped"] = True
    state["closed"] = True
    proc: subprocess.Popen[bytes] | None = state.get("proc")
    pipes: _SessionPipes | None = state.get("pipes")

    # Terminate the owned process tree FIRST so any blocked stdin writer thread
    # wakes with a broken pipe and releases Python's buffered stdin lock before close().
    terminated = False
    if sys.platform == "win32":
        job: int | None = state.get("job")
        tracker: Any = state.get("tracker")
        state["job"] = None
        state["tracker"] = None
        if job is not None:
            try:
                _kernel32.TerminateJobObject(job, 1)
                cleanup_started = time.monotonic()
                quiesced = _job_wait_quiesce(job)
                exits_ok = (
                    tracker.wait(max(0.0, _QUIESCE_BUDGET - (time.monotonic() - cleanup_started)))
                    if tracker is not None
                    else False
                )
                terminated = quiesced and exits_ok
            finally:
                try:
                    if tracker is not None:
                        tracker.close(wake=terminated)
                finally:
                    _kernel32.CloseHandle(job)
    else:
        pgid: int | None = state.get("pgid")
        state["pgid"] = None
        if pgid is not None:
            try:
                _posix_kill_group(pgid)
                terminated = _posix_wait_quiesce(pgid)
            finally:
                _POSIX_TOKENS.pop(pgid, None)
                _POSIX_STARTED.pop(pgid, None)
                _POSIX_SCANS.pop(pgid, None)
                _POSIX_UNVERIFIED.discard(pgid)

    if proc is not None and proc.poll() is None:
        try:
            proc.wait(timeout=_ROOT_EXIT_GRACE)
        except subprocess.TimeoutExpired:
            logger.debug("Owned session root process did not reap within grace period")
    if proc is not None and proc.stdin is not None:
        _close_stream_bounded(proc.stdin, timeout=0.5)
    if pipes is not None:
        pipes.close()
    state["termination_complete"] = terminated
    return terminated


_ORIG_RUN_OWNED = run_owned

__all__ = ["OwnedProcessSession", "OwnedRun", "OwnedSessionError", "run_owned"]
