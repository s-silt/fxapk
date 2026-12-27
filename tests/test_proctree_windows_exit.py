"""Windows owned-handle exit confirmation; only task-created sleepers are terminated."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes.wintypes import DWORD, HANDLE
from pathlib import Path
from threading import Lock
from types import SimpleNamespace

import pytest

from fxapk.core import proctree
from tests.windows_tracker_diagnostic import diagnose_tracker_assertion

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows native Job handles")


@pytest.fixture
def owned_sleeper():
    job = proctree._create_kill_on_close_job()
    assert job is not None
    tracker = None
    proc = None
    assigned = False
    try:
        tracker = proctree._JobExitTracker(job)
        # Start only a cmd builtin, not a Python launcher or site startup.
        # SET /P blocks on the private pipe until the parent closes its end.
        # A detached console process avoids an extra console host in this Job.
        executable = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        proc = subprocess.Popen(
            [str(executable), "/d", "/q", "/e:on", "/c", "set /p FXAPK_FIXTURE_WAIT="],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.DETACHED_PROCESS,
        )
        assigned = proctree._assign_pid_to_job(job, proc.pid)
        assert assigned
        deadline = time.monotonic() + 2
        while tracker.seen != 1 and not tracker.failed and time.monotonic() < deadline:
            tracker.changed.wait(0.02)
            tracker.changed.clear()
        with diagnose_tracker_assertion(tracker, lambda: proctree._job_process_counts(job)):
            assert tracker.seen == 1 and len(tracker.handles) == 1 and not tracker.failed
            assert proctree._job_process_counts(job) == (1, 1)
            get_process_id = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessId
            get_process_id.argtypes, get_process_id.restype = (HANDLE,), DWORD
            assert get_process_id(tracker.handles[0]) == proc.pid
            assert proc.poll() is None
        yield job, tracker, proc
    finally:
        try:
            # This Job is ours. If assignment failed, EOF still releases cmd.
            if assigned:
                proctree._kernel32.TerminateJobObject(job, 1)
            if proc is not None:
                assert proc.stdin is not None
                proc.stdin.close()
                proc.wait(timeout=5)
        finally:
            try:
                if tracker is not None:
                    tracker.close()
            finally:
                proctree._kernel32.CloseHandle(job)


@pytest.mark.parametrize("budget", [0.0, 0.03])
@pytest.mark.wallclock
def test_real_live_owned_handle_is_rejected_even_when_job_count_is_zero(
    owned_sleeper, monkeypatch, budget,
):
    _job, tracker, _proc = owned_sleeper
    monkeypatch.setattr(proctree, "_job_process_counts", lambda _job: (0, 1))
    assert proctree._kernel32.WaitForSingleObject(tracker.handles[0], 0) == 258
    started = time.monotonic()
    assert tracker.wait(budget) is False
    assert time.monotonic() - started < 1
    assert proctree._kernel32.WaitForSingleObject(tracker.handles[0], 0) == 258


def test_original_handle_exit_is_confirmed_after_job_termination(owned_sleeper):
    job, tracker, proc = owned_sleeper
    assert proctree._kernel32.TerminateJobObject(job, 1)
    proc.wait(timeout=5)
    assert tracker.wait(1.0) is True


def test_missing_member_notification_remains_unconfirmed(owned_sleeper, monkeypatch):
    job, tracker, proc = owned_sleeper
    proctree._kernel32.TerminateJobObject(job, 1)
    proc.wait(timeout=5)
    monkeypatch.setattr(proctree, "_job_process_counts", lambda _job: (0, 2))
    assert tracker.wait(0.03) is False


@pytest.mark.parametrize("state", [0xFFFFFFFF, 128])
def test_native_wait_failure_never_becomes_complete(owned_sleeper, monkeypatch, state):
    job, tracker, proc = owned_sleeper
    proctree._kernel32.TerminateJobObject(job, 1)
    proc.wait(timeout=5)
    monkeypatch.setattr(proctree._kernel32, "WaitForSingleObject", lambda _handle, _timeout: state)
    assert tracker.wait(0.03) is False


def test_accounting_query_failure_remains_unconfirmed(owned_sleeper, monkeypatch):
    _job, tracker, _proc = owned_sleeper
    monkeypatch.setattr(proctree, "_job_process_counts", lambda _job: None)
    assert tracker.wait(0.03) is False


def test_failed_collector_remains_unconfirmed(owned_sleeper):
    _job, tracker, _proc = owned_sleeper
    tracker.failed = True
    assert tracker.wait(0.03) is False


def test_collector_failure_during_final_confirmation_remains_unconfirmed(
    owned_sleeper, monkeypatch,
):
    job, tracker, proc = owned_sleeper
    proctree._kernel32.TerminateJobObject(job, 1)
    proc.wait(timeout=5)
    calls = []

    def counts(_job):
        calls.append(None)
        if len(calls) == 2:
            tracker.failed = True
        return 0, 1

    monkeypatch.setattr(proctree, "_job_process_counts", counts)
    assert tracker.wait(0.03) is False


@pytest.mark.parametrize("fail_second", [False, True], ids=["healthy", "collector_fails"])
def test_final_confirmation_rechecks_collector_state_without_native_fixture(
    monkeypatch, fail_second,
):
    # Exercise the real wait method, without creating a Job, thread or process.
    tracker = object.__new__(proctree._JobExitTracker)
    tracker.job = object()
    handle = object()
    tracker.handles = [handle]
    tracker.seen, tracker.failed = 1, False
    tracker.lock = Lock()
    calls = []
    count_calls = 0

    def counts(job):
        nonlocal count_calls
        assert job is tracker.job
        count_calls += 1
        calls.append("counts")
        if count_calls == 2 and fail_second:
            tracker.failed = True
        return 0, 1

    def wait_for_handle(actual, timeout):
        assert actual is handle and timeout == 0
        calls.append("handle_wait")
        return 0  # Synthetic signaled handle.

    # Advance synthetic time without depending on the number of clock reads.
    # Exhaustion bounds unexpected loops; do not patch the shared time module.
    clock = iter(tick / 1000 for tick in range(101))
    monkeypatch.setattr(proctree, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(proctree, "_job_process_counts", counts)
    monkeypatch.setattr(
        proctree, "_kernel32", SimpleNamespace(WaitForSingleObject=wait_for_handle),
    )

    assert tracker.wait(0.03) is (not fail_second)
    assert count_calls == 2
    assert calls == ["counts", "handle_wait", "counts"]
    assert tracker.failed is fail_second


@pytest.mark.wallclock
def test_collector_lock_cannot_extend_cleanup_budget(owned_sleeper):
    _job, tracker, _proc = owned_sleeper
    tracker.lock.acquire()
    try:
        started = time.monotonic()
        assert tracker.wait(0.03) is False
        assert time.monotonic() - started < 1
    finally:
        tracker.lock.release()


def test_recycled_foreign_pid_is_not_retained_or_waited(monkeypatch):
    tracker = object.__new__(proctree._JobExitTracker)
    tracker.job, tracker.handles, tracker.failed = 3, [], False
    closed = []
    monkeypatch.setattr(proctree._kernel32, "OpenProcess", lambda *_args: 42)
    monkeypatch.setattr(proctree._kernel32, "IsProcessInJob", lambda *_args: False)
    monkeypatch.setattr(proctree._kernel32, "CloseHandle", lambda handle: closed.append(handle))
    tracker._capture(42)
    assert tracker.failed is True and tracker.handles == [] and closed == [42]


@pytest.mark.parametrize(("error", "failed"), [(87, False), (5, True)])
def test_already_gone_and_access_denied_are_distinguished(monkeypatch, error, failed):
    tracker = object.__new__(proctree._JobExitTracker)
    tracker.job, tracker.handles, tracker.failed = 3, [], False
    monkeypatch.setattr(proctree._kernel32, "OpenProcess", lambda *_args: None)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: error)
    tracker._capture(42)
    assert tracker.failed is failed and tracker.handles == []


def test_tracking_setup_failure_never_releases_command(monkeypatch, tmp_path):
    marker = tmp_path / "never-run.txt"

    def unavailable(_job):
        raise OSError("synthetic tracker setup failure")

    monkeypatch.setattr(proctree, "_JobExitTracker", unavailable)
    result = proctree.run_owned(
        [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"], timeout=1.0,
    )
    assert not marker.exists()
    assert result.ownership_complete is False
    assert result.termination_complete is True
    assert "exit_tracking_unavailable" in result.reason_codes


def test_native_exit_verification_failure_is_preserved_in_public_result(monkeypatch):
    monkeypatch.setattr(proctree._JobExitTracker, "wait", lambda _self, _budget: False)
    result = proctree.run_owned([sys.executable, "-c", "print('synthetic')"], timeout=5.0)
    assert result.timed_out is False
    assert result.ownership_complete is True
    assert result.termination_complete is False
    assert "process_exit_unverified" in result.reason_codes


@pytest.mark.parametrize(("key", "message", "pid", "stop", "failed"), [
    (2, 0, None, True, False), (2, 0, None, False, True),
    (2, 6, None, True, True), (2, 0, 7, True, True), (3, 0, None, True, True),
    (1, 6, 7, False, False), (1, 7, 7, False, False),
])
def test_collector_recognizes_only_local_retirement(monkeypatch, key, message, pid, stop, failed):
    from threading import Event

    tracker = object.__new__(proctree._JobExitTracker)
    tracker.stop, tracker.changed, tracker.lock = Event(), Event(), Lock()
    tracker.port, tracker.seen, tracker.failed = 17, 0, False
    captured, polls = [], []
    tracker._capture = captured.append

    def receive(port, msg_out, key_out, pid_out, delay):
        polls.append((port, delay))
        if len(polls) == 1:
            msg_out._obj.value, key_out._obj.value, pid_out._obj.value = message, key, pid
            if stop:
                tracker.stop.set()
        else:
            tracker.stop.set()
            key_out._obj.value = proctree._TRACKER_WAKE_KEY
        return True

    monkeypatch.setattr(proctree._kernel32, "GetQueuedCompletionStatus", receive)
    tracker._collect()
    assert tracker.failed is failed
    assert polls == [(17, 50)] * (2 if key == 1 else 1)
    assert captured == ([7] if key == 1 and message == 6 else [])
    assert tracker.seen == len(captured)


@pytest.mark.parametrize("mode", ["missing", "rejected", OSError, KeyboardInterrupt, SystemExit])
def test_retirement_wake_failure_keeps_join_and_cleanup(monkeypatch, mode):
    from threading import Event

    tracker = object.__new__(proctree._JobExitTracker)
    tracker.stop, tracker.handle_lock, tracker.handles, tracker.port = Event(), Lock(), [11], 12
    events = []
    tracker.thread = SimpleNamespace(
        join=lambda timeout: events.append(("join", timeout)), is_alive=lambda: False,
    )

    def wake(*args):
        events.append((tracker.stop.is_set(), args))
        if isinstance(mode, type):
            raise mode("synthetic wake")
        return False

    monkeypatch.setattr(proctree, "_post_completion", None if mode == "missing" else wake)
    monkeypatch.setattr(proctree._kernel32, "CloseHandle", events.append)
    if mode in (KeyboardInterrupt, SystemExit):
        with pytest.raises(mode, match="synthetic wake"):
            tracker.close(wake=True)
    else:
        tracker.close(wake=True)
    expected = [] if mode == "missing" else [(True, (12, 0, 2, None))]
    assert events == [*expected, ("join", proctree._ROOT_EXIT_GRACE), 11, 12]


@pytest.mark.parametrize("mode", ["success", "nonzero", "unverified", "timeout"])
def test_only_verified_success_wakes_own_collector(monkeypatch, mode):
    posted, trackers = [], []
    original = proctree._post_completion

    def post(port, *args):
        tracker, = trackers
        posted.append((port == tracker.port, tracker.stop.is_set(),
                       proctree._job_process_counts(tracker.job) == (0, tracker.seen)))
        return original(port, *args)

    class ObservedTracker(proctree._JobExitTracker):
        def __init__(self, job):
            super().__init__(job)
            trackers.append(self)

    monkeypatch.setattr(proctree, "_post_completion", post)
    monkeypatch.setattr(proctree, "_JobExitTracker", ObservedTracker)
    if mode == "unverified":
        monkeypatch.setattr(ObservedTracker, "wait", lambda *_: False)
    if mode == "timeout":
        # Inject the deadline verdict after the real wait; do not race interpreter startup.
        wait = proctree._OutputPipes.wait_for_root
        def timed_out(*args):
            wait(*args)
            return True
        monkeypatch.setattr(proctree._OutputPipes, "wait_for_root", timed_out)
    code = "raise SystemExit(3)" if mode == "nonzero" else "pass"
    result = proctree.run_owned([sys.executable, "-I", "-c", code], timeout=10)
    if mode != "timeout":
        assert result.returncode == (3 if mode == "nonzero" else 0)
    assert result.ownership_complete
    assert result.timed_out is (mode == "timeout")
    assert result.termination_complete is (mode != "unverified")
    assert posted == ([(True, True, True)] if mode == "success" else [])
    tracker, = trackers
    assert not tracker.thread.is_alive() and not tracker.handles


def test_retirement_wake_ports_are_private():
    from contextlib import ExitStack

    def empty_job(stack):
        job = proctree._create_kill_on_close_job()
        assert job is not None
        stack.callback(proctree._kernel32.CloseHandle, job)
        tracker = proctree._JobExitTracker(job)
        stack.callback(tracker.close, wake=True)
        assert tracker.wait(1)
        return tracker

    with ExitStack() as outer:
        first = empty_job(outer)
        with ExitStack() as inner:
            second = empty_job(inner)
            assert first.port != second.port
        assert not second.thread.is_alive() and not second.failed
        assert first.thread.is_alive() and not first.stop.is_set() and not first.failed
    assert not first.thread.is_alive() and not first.failed
