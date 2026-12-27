"""E2：取消必须停掉已准入的阻塞 provider，并结束它拉起的子进程。"""

from __future__ import annotations

import signal
import subprocess
import sys
import threading
import time

import psutil
import pytest

from fxapk.core.enrichment import enrich_selected_targets, wait_interruptible
from fxapk.core.enrichment_budget import EnrichmentBudget
from fxapk.core.models import Endpoint, EnrichmentResult
from fxapk.core.registry import BaseEnricher


class _Blocking(BaseEnricher):
    name = "blocking-provider"
    applies_to = ["domain"]

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.pid: int | None = None
        self.started = threading.Event()

    def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
        self.calls.append(endpoint.value)
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.pid = proc.pid
        self.started.set()
        wait_interruptible(6)
        return EnrichmentResult(
            provider=self.name, ok=True, data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
        )


class _Following(BaseEnricher):
    name = "following-provider"
    applies_to = ["domain"]

    def __init__(self) -> None:
        self.calls: list[str] = []

    def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
        self.calls.append(endpoint.value)
        return EnrichmentResult(
            provider=self.name, ok=True, data={"org": "SYNTHETIC-FOLLOWING", "_source_status": "hit"},
        )


def _reap(pid: int | None) -> None:
    if pid is None or not psutil.pid_exists(pid):
        return
    proc = psutil.Process(pid)
    proc.kill()
    proc.wait(timeout=2)


@pytest.mark.wallclock
def test_cancel_stops_blocking_provider_and_its_child(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 1)
    blocking = _Blocking()
    following = _Following()
    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]
    budget = EnrichmentBudget(total=6)

    def interrupt() -> None:
        assert blocking.started.wait(timeout=10)
        time.sleep(0.1)
        import _thread
        _thread.interrupt_main()

    threading.Thread(target=interrupt, daemon=True).start()
    status = "returned"
    t0 = time.monotonic()
    try:
        enrich_selected_targets(
            endpoints, [blocking, following], include_case_close=True, budget=budget,
        )
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    elapsed = time.monotonic() - t0
    child_alive = blocking.pid is not None and psutil.pid_exists(blocking.pid)
    try:
        assert status == "keyboard_interrupt"
        assert elapsed <= 5
        assert blocking.calls == ["target-0.example.invalid"]
        assert following.calls == []
        assert child_alive is False
        assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
        assert budget.snapshot()["admitted"] == 1
        assert endpoints[0].enrichment["source_status"]["blocking-provider"] == {
            "status": "failed", "reason": "cancelled",
        }
        assert endpoints[0].enrichment["source_status"]["following-provider"]["status"] == "skipped"
        assert endpoints[1].enrichment["source_status"]["blocking-provider"]["reason"] == "cancelled"
        assert "blocking-provider" not in endpoints[0].enrichment
    finally:
        _reap(blocking.pid)


@pytest.mark.wallclock
def test_parallel_cancel_stops_each_blocking_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 2)
    pids: list[int] = []
    lock = threading.Lock()
    ready = threading.Event()

    class _Parallel(BaseEnricher):
        name = "blocking-provider"
        applies_to = ["domain"]

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            with lock:
                pids.append(proc.pid)
                if len(pids) >= 2:
                    ready.set()
            wait_interruptible(6)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]
    budget = EnrichmentBudget(total=6)

    def interrupt() -> None:
        assert ready.wait(timeout=10)
        time.sleep(0.1)
        import _thread
        _thread.interrupt_main()

    threading.Thread(target=interrupt, daemon=True).start()
    t0 = time.monotonic()
    try:
        enrich_selected_targets(endpoints, [_Parallel()], include_case_close=True, budget=budget)
        status = "returned"
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    elapsed = time.monotonic() - t0
    try:
        assert status == "keyboard_interrupt"
        assert elapsed <= 5
        assert len(pids) == 2
        assert [psutil.pid_exists(pid) for pid in pids] == [False, False]
        assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
    finally:
        for pid in pids:
            _reap(pid)


def test_without_cancel_both_providers_run_and_budget_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 1)

    class _Quick(BaseEnricher):
        name = "quick-provider"
        applies_to = ["domain"]

        def __init__(self) -> None:
            self.calls: list[str] = []

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            self.calls.append(endpoint.value)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-OK", "_source_status": "hit"},
            )

    first, second = _Quick(), _Quick()
    second.name = "quick-following"
    endpoint = Endpoint(kind="domain", value="target-0.example.invalid")
    budget = EnrichmentBudget(total=6)
    enrich_selected_targets([endpoint], [first, second], include_case_close=True, budget=budget)
    assert first.calls == [endpoint.value]
    assert second.calls == [endpoint.value]
    assert budget.snapshot()["admitted"] == 2
    assert endpoint.enrichment["quick-provider"]["org"] == "SYNTHETIC-OK"


def _no_enrich_threads() -> None:
    names = [item.name for item in threading.enumerate() if item.name.startswith("enrich") and item.is_alive()]
    assert names == []


@pytest.mark.parametrize("second_started", [True, False], ids=["both-started", "one-queued"])
def test_late_blocking_result_is_cancelled_not_published(
    monkeypatch: pytest.MonkeyPatch, second_started: bool,
) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 2)
    from fxapk.core import enrichment

    release = threading.Event()
    required_started = threading.Event()
    expected_started = 2 if second_started else 1
    if not second_started:
        from concurrent.futures import Future, ThreadPoolExecutor

        class _OneQueuedExecutor(ThreadPoolExecutor):
            submissions = 0

            def submit(self, *args, **kwargs):
                self.submissions += 1
                if self.submissions == 2:
                    return Future()  # pending work, not yet started
                return super().submit(*args, **kwargs)

        monkeypatch.setattr(enrichment, "ThreadPoolExecutor", _OneQueuedExecutor)
    interrupt_entered = threading.Event()
    started_lock = threading.Lock()
    started_count = 0

    class _Wait(BaseEnricher):
        name = "blocking-provider"
        applies_to = ["domain"]

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            del endpoint
            nonlocal started_count
            with started_lock:
                started_count += 1
                if started_count == expected_started:
                    required_started.set()
            release.wait(timeout=10)
            return EnrichmentResult(
                provider=self.name,
                ok=True,
                data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    class _Next(BaseEnricher):
        name = "following-provider"
        applies_to = ["domain"]

        def __init__(self) -> None:
            self.calls: list[str] = []

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            self.calls.append(endpoint.value)
            return EnrichmentResult(
                provider=self.name,
                ok=True,
                data={"org": "SYNTHETIC-FOLLOWING", "_source_status": "hit"},
            )

    def _interrupt(_pending: set) -> tuple:
        assert required_started.wait(timeout=10), "started worker count not reached before interrupt"
        interrupt_entered.set()
        raise KeyboardInterrupt

    monkeypatch.setattr(enrichment, "_wait_bounded", _interrupt)
    def _release_after_interrupt() -> None:
        if interrupt_entered.wait(timeout=10):
            enrichment._cancel_sleep.wait(timeout=10)
        release.set()

    helper = threading.Thread(target=_release_after_interrupt, daemon=True)
    helper.start()
    blocking = _Wait()
    following = _Next()
    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]
    status = "returned"
    try:
        enrich_selected_targets(
            endpoints, [blocking, following], include_case_close=True, budget=EnrichmentBudget(total=6),
        )
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    finally:
        release.set()
        helper.join(timeout=5)
    assert status == "keyboard_interrupt"
    assert following.calls == []
    assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
    assert started_count == expected_started
    for index, endpoint in enumerate(endpoints):
        assert endpoint.enrichment["source_status"]["blocking-provider"] == {
            "status": "failed" if index < expected_started else "skipped",
            "reason": "cancelled",
        }
        assert endpoint.enrichment["source_status"]["following-provider"]["status"] == "skipped"
    _no_enrich_threads()


def test_cancel_during_payload_normalization_does_not_commit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 1)
    from fxapk.core import enrichment

    def _strict(payload: dict) -> dict:
        enrichment._cancel_sleep.set()
        return payload

    monkeypatch.setattr(enrichment, "_strict_provider_payload", _strict)

    class _Hit(BaseEnricher):
        name = "blocking-provider"
        applies_to = ["domain"]

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            del endpoint
            return EnrichmentResult(
                provider=self.name,
                ok=True,
                data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    class _Next(BaseEnricher):
        name = "following-provider"
        applies_to = ["domain"]

        def __init__(self) -> None:
            self.calls: list[str] = []

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            self.calls.append(endpoint.value)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-FOLLOWING", "_source_status": "hit"},
            )

    following = _Next()
    endpoint = Endpoint(kind="domain", value="target-0.example.invalid")
    status = "returned"
    try:
        enrich_selected_targets(
            [endpoint], [_Hit(), following], include_case_close=True, budget=EnrichmentBudget(total=6),
        )
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    assert status == "keyboard_interrupt"
    assert following.calls == []
    assert "SYNTHETIC-LATE" not in str(endpoint.enrichment)
    assert endpoint.enrichment["source_status"]["blocking-provider"] == {
        "status": "failed",
        "reason": "cancelled",
    }
    assert endpoint.enrichment["source_status"]["following-provider"]["status"] == "skipped"


def test_custom_sleep_keyboard_interrupt_is_not_swallowed() -> None:
    from fxapk.core import enrichment

    original = time.sleep

    def _custom(_seconds: float) -> None:
        raise KeyboardInterrupt

    time.sleep = _custom
    raised = False
    try:
        with enrichment._interruptible_sleep():
            time.sleep(1)
    except KeyboardInterrupt:
        raised = True
    finally:
        current = time.sleep
        time.sleep = original
    assert raised is True
    assert current is _custom


# _thread.interrupt_main 只安排信号处理函数、不发真实信号，打断不了主线程正在进行的 sleep：
# https://docs.python.org/3/library/_thread.html#thread.interrupt_main
_DIRECT_BLOCK_SECONDS = 6.0


@pytest.mark.wallclock
def test_direct_sleep_provider_single_worker_cancel_waits_for_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 1)
    original_sleep = time.sleep

    class _DirectBlocking(_Blocking):
        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            self.calls.append(endpoint.value)
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            self.pid = proc.pid
            self.started.set()
            assert time.sleep is original_sleep  # 调度期间 time.sleep 未被替换
            time.sleep(_DIRECT_BLOCK_SECONDS)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    blocking = _DirectBlocking()
    following = _Following()
    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]
    budget = EnrichmentBudget(total=6)

    def interrupt() -> None:
        assert blocking.started.wait(timeout=10)
        time.sleep(0.1)
        import _thread
        _thread.interrupt_main()

    threading.Thread(target=interrupt, daemon=True).start()
    status = "returned"
    t0 = time.monotonic()
    try:
        enrich_selected_targets(endpoints, [blocking, following], include_case_close=True, budget=budget)
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    elapsed = time.monotonic() - t0
    child_alive = blocking.pid is not None and psutil.pid_exists(blocking.pid)
    try:
        assert status == "keyboard_interrupt"
        assert elapsed <= _DIRECT_BLOCK_SECONDS + 3
        assert blocking.calls == ["target-0.example.invalid"]
        assert following.calls == []
        assert child_alive is False
        assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
        assert endpoints[0].enrichment["source_status"]["blocking-provider"] == {
            "status": "failed", "reason": "cancelled",
        }
        assert endpoints[0].enrichment["source_status"]["following-provider"]["status"] == "skipped"
        assert endpoints[1].enrichment["source_status"]["blocking-provider"]["reason"] == "cancelled"
    finally:
        _reap(blocking.pid)
    assert time.sleep is original_sleep


@pytest.mark.wallclock
def test_direct_sleep_provider_parallel_cancel_waits_for_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 2)
    pids: list[int] = []
    lock = threading.Lock()
    ready = threading.Event()
    original_sleep = time.sleep

    class _Parallel(BaseEnricher):
        name = "blocking-provider"
        applies_to = ["domain"]

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            with lock:
                pids.append(proc.pid)
                if len(pids) >= 2:
                    ready.set()
            assert time.sleep is original_sleep
            time.sleep(_DIRECT_BLOCK_SECONDS)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]

    def interrupt() -> None:
        assert ready.wait(timeout=10)
        time.sleep(0.1)
        import _thread
        _thread.interrupt_main()

    threading.Thread(target=interrupt, daemon=True).start()
    t0 = time.monotonic()
    try:
        enrich_selected_targets(endpoints, [_Parallel()], include_case_close=True,
                                budget=EnrichmentBudget(total=6))
        status = "returned"
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    elapsed = time.monotonic() - t0
    try:
        assert status == "keyboard_interrupt"
        assert elapsed <= _DIRECT_BLOCK_SECONDS + 3
        assert len(pids) == 2
        assert [psutil.pid_exists(pid) for pid in pids] == [False, False]
        assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
        for endpoint in endpoints:
            assert endpoint.enrichment["source_status"]["blocking-provider"] == {
                "status": "failed", "reason": "cancelled",
            }
        _no_enrich_threads()
    finally:
        for pid in pids:
            _reap(pid)
    assert time.sleep is original_sleep


@pytest.mark.wallclock
def test_direct_sleep_provider_single_worker_real_sigint_exits_promptly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 1)

    class _DirectBlocking(_Blocking):
        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            self.calls.append(endpoint.value)
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            self.pid = proc.pid
            self.started.set()
            time.sleep(_DIRECT_BLOCK_SECONDS)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    blocking = _DirectBlocking()
    following = _Following()
    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]

    def interrupt() -> None:
        assert blocking.started.wait(timeout=10)
        time.sleep(0.1)
        # POSIX 的 raise() 把信号发给调用线程，要打断主线程须定向发送；Windows 没有 pthread_kill：
        # https://docs.python.org/3/library/signal.html#signal.pthread_kill
        main_ident = threading.main_thread().ident
        if hasattr(signal, "pthread_kill") and main_ident is not None:
            signal.pthread_kill(main_ident, signal.SIGINT)
        else:
            signal.raise_signal(signal.SIGINT)

    threading.Thread(target=interrupt, daemon=True).start()
    status = "returned"
    t0 = time.monotonic()
    try:
        enrich_selected_targets(endpoints, [blocking, following], include_case_close=True,
                                budget=EnrichmentBudget(total=6))
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    elapsed = time.monotonic() - t0
    child_alive = blocking.pid is not None and psutil.pid_exists(blocking.pid)
    try:
        assert status == "keyboard_interrupt"
        assert elapsed <= 5
        assert following.calls == []
        assert child_alive is False
        assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
        assert endpoints[0].enrichment["source_status"]["blocking-provider"] == {
            "status": "failed", "reason": "cancelled",
        }
        assert endpoints[1].enrichment["source_status"]["blocking-provider"]["reason"] == "cancelled"
    finally:
        _reap(blocking.pid)


@pytest.mark.wallclock
def test_parallel_cancel_sends_no_follow_up_builtin_http_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from fxapk.enrichers import _http

    monkeypatch.setattr("fxapk.core.enrichment.ENRICH_MAX_WORKERS", 2)
    monkeypatch.delenv("FXAPK_HTTP_RATE_LIMITS", raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    received: list[str] = []
    lock = threading.Lock()
    in_flight = threading.Event()
    release = threading.Event()

    class _SlowHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            with lock:
                received.append(self.path)
                if len(received) >= 2:
                    in_flight.set()
            release.wait(1.5)
            body = b"{}"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            del args

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    class _Sequential(BaseEnricher):
        name = "sequential-http"
        applies_to = ["domain"]

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            for index in range(3):
                _http.capped_get(f"{base}/{endpoint.value}/{index}", timeout=10)
            return EnrichmentResult(
                provider=self.name, ok=True, data={"org": "SYNTHETIC-LATE", "_source_status": "hit"},
            )

    endpoints = [Endpoint(kind="domain", value=f"target-{index}.example.invalid") for index in range(2)]

    def interrupt() -> None:
        assert in_flight.wait(timeout=10)
        time.sleep(0.1)
        import _thread
        _thread.interrupt_main()

    threading.Thread(target=interrupt, daemon=True).start()
    status = "returned"
    t0 = time.monotonic()
    try:
        enrich_selected_targets(endpoints, [_Sequential()], include_case_close=True,
                                budget=EnrichmentBudget(total=6))
    except KeyboardInterrupt:
        status = "keyboard_interrupt"
    elapsed = time.monotonic() - t0
    try:
        assert status == "keyboard_interrupt"
        assert sorted(received) == sorted(f"/{ep.value}/0" for ep in endpoints)
        assert elapsed <= 5
        assert all("SYNTHETIC-LATE" not in str(item.enrichment) for item in endpoints)
        for endpoint in endpoints:
            assert endpoint.enrichment["source_status"]["sequential-http"] == {
                "status": "failed", "reason": "cancelled",
            }
        _no_enrich_threads()
    finally:
        release.set()
        server.shutdown()
        server.server_close()
