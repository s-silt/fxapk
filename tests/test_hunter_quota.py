"""No live Hunter calls: exercise accounting, concurrency and fail-closed I/O."""
from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import json
import multiprocessing
import os
import sqlite3

import pytest
import requests
from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core import hunter_quota as quota
from fxapk.core.models import Endpoint
from fxapk.core.response_evidence import capture_responses, retain_response
from fxapk.enrichers.multisource import HunterPassiveEnricher, FofaPassiveEnricher
from fxapk.enrichers.multisource import _business_error


def account(remaining=500, phone="10000000000", limit=500):
    return {"code": 200, "data": {"rest_free_point": remaining, "day_free_point": limit,
            "rest_equity_point": 10000, "personal_info": {"phone": phone}}}


class Response:
    status_code = 200

    def __init__(self, body, url):
        self.body, self.url = body, url
        self.content = json.dumps(body).encode()

    def json(self):
        return self.body

    def raise_for_status(self):
        pass


class Session:
    def __init__(self, info=None, cost=10, error=None):
        self.info = account() if info is None else info
        self.cost, self.error, self.calls = cost, error, []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url.endswith("userInfo"):
            response = Response(self.info, url)
        else:
            if self.error:
                raise self.error
            response = Response({"code": 200, "data": {"arr": [], "consume_quota": self.cost}}, url)
        retain_response(response)
        return response


@pytest.fixture(autouse=True)
def isolated_quota(tmp_path, monkeypatch):
    monkeypatch.setenv("FXAPK_HUNTER_QUOTA_DB", str(tmp_path / "quota.sqlite3"))
    monkeypatch.setenv("FXAPK_HUNTER_KEY", "SYNTHETIC_QUOTA_KEY")


def run(session=None):
    adapter = HunterPassiveEnricher(session=session or Session())
    result = adapter.enrich(Endpoint(kind="domain", value="quota.example.test"))
    return result, adapter.receipt


def used():
    with sqlite3.connect(quota.quota_path()) as db:
        return db.execute("SELECT sum(used) FROM budget").fetchone()[0]


def test_hunter_busy_message_is_rate_limited():
    error = _business_error({"code": 429, "message": "请求太多啦，稍后再试试"})
    assert error.category == "rate_limited"
    assert _business_error({"errmsg": "今日次数已用完"}).category == "quota_insufficient"


def test_fofa_basic_profile_preserves_canonical_column_positions(monkeypatch):
    monkeypatch.setenv("FXAPK_FOFA_FIELD_PROFILE", "basic")
    session = Session()
    adapter = FofaPassiveEnricher(session=session)
    endpoint = Endpoint(kind="ip", value="203.0.113.5")
    adapter._lookup(endpoint, "synthetic")
    assert session.calls[0][1]["params"]["fields"] == "host,ip,port"
    result = adapter._normalize({"results": [["203.0.113.5:443", "203.0.113.5", "443"]], "size": 1}, endpoint)
    assert result["records"][0][1:3] == ["203.0.113.5", "443"]
    assert result["records"][0][3:] == [None] * 8
    with pytest.raises(ValueError, match="field_count"):
        adapter._normalize({"results": [["bad"]]}, endpoint)


def test_fofoapi_documented_fields_map_to_canonical_columns(monkeypatch):
    monkeypatch.setenv("FXAPK_FOFA_URL", "https://fofoapi.com")  # leak-scan: allow public relay API hostname required for provider-specific protocol compatibility
    monkeypatch.setenv("FXAPK_FOFA_FIELD_PROFILE", "full")
    session = Session()
    adapter = FofaPassiveEnricher(session=session)
    endpoint = Endpoint(kind="ip", value="203.0.113.5")
    adapter._lookup(endpoint, "synthetic")
    assert session.calls[0][1]["params"]["fields"].endswith("location.country,location.region,location.city,asn,org")
    row = ["203.0.113.5:443", "203.0.113.5", "443", "https", "title", "server", "ZZ", "region", "city", "64500", "example"]
    result = adapter._normalize({"results": [row], "size": 1}, endpoint)
    assert result["records"][0][1:] == row[1:]


@pytest.mark.parametrize("total", [0, "0"])
def test_null_empty_search_is_no_record_and_charges_actual_cost(total):
    class EmptySession(Session):
        def get(self, url, **kwargs):
            response = super().get(url, **kwargs)
            if not url.endswith("userInfo"):
                response.body["data"].update(arr=None, total=total)
            return response

    result, _ = run(EmptySession(cost=1))
    assert result.data["_source_status"] == "no_record"
    assert used() == 1


@pytest.mark.parametrize("data", [
    {"arr": None}, {"arr": None, "total": 1},
    {"arr": None, "total": False}, {"total": 0},
    {"arr": [None], "total": 0}, {"arr": None, "total": 0.0},
])
def test_null_or_malformed_records_do_not_hide_missing_evidence(data):
    adapter = HunterPassiveEnricher(session=Session())
    with pytest.raises(ValueError):
        adapter._normalize({"code": 200, "data": data},
                           Endpoint(kind="domain", value="quota.example.test"))


def test_shared_daily_cap_across_instances_threads_and_rotated_key(monkeypatch):
    def query(_):
        return run()[0].data["_source_status"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        states = list(pool.map(query, range(60)))
    assert states.count("no_record") == 50
    assert states.count("skipped") == 10
    assert used() == 500
    monkeypatch.setenv("FXAPK_HUNTER_KEY", "ROTATED_SYNTHETIC_KEY")
    session = Session()
    result, receipt = run(session)
    assert result.data["_error_type"] == "hunter_daily_free_limit"
    assert receipt["search_attempted"] is False
    assert len(session.calls) == 1


def _reserve_in_process(path):
    os.environ["FXAPK_HUNTER_QUOTA_DB"] = path
    identity, remaining, limit = quota.account_balance(account())
    try:
        with quota.quota_store() as store:
            store.reserve(identity, remaining, limit, quota.local_day())
        return True
    except quota.HunterQuotaError as exc:
        assert exc.category == "hunter_daily_free_limit"
        return False


def test_process_reservations_survive_exit_and_serialize():
    identity, remaining, limit = quota.account_balance(account())
    with quota.quota_store() as store:
        for _ in range(48):
            store.reserve(identity, remaining, limit, quota.local_day())
    with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context("spawn")) as pool:
        allowed = list(pool.map(_reserve_in_process, [str(quota.quota_path())] * 8))
    assert sum(allowed) == 2
    assert used() == 500  # Unsettled reservations are never automatically released.


@pytest.mark.parametrize("remaining", [0, 1, 9])
def test_live_free_balance_blocks_paid_fallback(remaining):
    session = Session(account(remaining))
    result, receipt = run(session)
    assert result.data["_source_status"] == "skipped"
    assert len(session.calls) == 1 and receipt["search_attempted"] is False


def test_web_spending_is_included_and_exact_last_page_allowed():
    result, receipt = run(Session(account(10)))
    assert result.data["_source_status"] == "no_record"
    assert receipt["quota"]["accounted_points"] == 500
    assert run(Session(account(10)))[0].data["_source_status"] == "skipped"


@pytest.mark.parametrize("cost,expected", [("消耗积分：1", 1), (0, 0), (None, 10), (True, 10), (-1, 10), ("bad", 10)])
def test_actual_cost_or_conservative_reservation(cost, expected):
    run(Session(cost=cost))
    assert used() == expected


def test_timeout_keeps_reservation():
    result, receipt = run(Session(error=requests.Timeout()))
    assert result.data["_source_status"] == "failed"
    assert used() == 10
    assert receipt["quota"]["status"] == "reserved"
    assert result.data["_error_type"] != "hunter_quota_store_unavailable"


def test_changed_cost_contract_blocks_further_queries():
    run(Session(cost=11))
    session = Session()
    result, _ = run(session)
    assert result.data["_error_type"] == "hunter_cost_contract_changed"
    assert len(session.calls) == 1


@pytest.mark.parametrize("info", [account(-1), account(True), account(501), account(500, limit=-1),
                                 account(phone="masked***"), {"code": 200, "data": {}}, {}])
def test_unknown_account_or_balance_never_searches(info):
    session = Session(info)
    assert run(session)[0].data["_source_status"] == "failed"
    assert len(session.calls) == 1


def test_corrupt_or_unwritable_store_blocks_before_network(tmp_path, monkeypatch):
    quota.quota_path().write_bytes(b"not a database")
    session = Session()
    result, _ = run(session)
    assert result.data["_error_type"] == "hunter_quota_store_unavailable"
    assert not session.calls
    monkeypatch.setenv("FXAPK_HUNTER_QUOTA_DB", str(tmp_path))
    session = Session()
    assert run(session)[0].data["_source_status"] == "failed"
    assert not session.calls


def test_new_day_and_clock_rollback(monkeypatch):
    monkeypatch.setattr(quota, "local_day", lambda: "2026-09-24")
    run(Session(account(10)))
    monkeypatch.setattr(quota, "local_day", lambda: "2026-09-25")
    assert run()[0].data["_source_status"] == "no_record"
    monkeypatch.setattr(quota, "local_day", lambda: "2026-09-23")
    assert run()[0].data["_error_type"] == "hunter_quota_clock_rollback"


def test_account_body_and_credentials_not_retained(tmp_path):
    with capture_responses(tmp_path / "evidence") as artifacts:
        _, receipt = run()
    assert len(artifacts) == 1
    assert "10000000000" not in json.dumps(receipt)
    assert "SYNTHETIC_QUOTA_KEY" not in json.dumps(receipt)
    assert b"10000000000" not in quota.quota_path().read_bytes()
    assert b"SYNTHETIC_QUOTA_KEY" not in quota.quota_path().read_bytes()
    assert len(receipt["responses"]) == 2


def test_query_stays_within_free_history_and_no_redirects():
    session = Session()
    run(session)
    from datetime import datetime, timedelta
    params = session.calls[1][1]["params"]
    assert datetime.fromisoformat(params["end_time"]) - datetime.fromisoformat(params["start_time"]) == timedelta(days=29)
    assert params["page_size"] == 10
    assert all(call[1]["allow_redirects"] is False for call in session.calls)


def test_batch_dry_run_does_not_read_account_or_reserve(tmp_path, monkeypatch):
    session = Session()
    monkeypatch.setattr("fxapk.core.registry.discover_enrichers", lambda: [HunterPassiveEnricher(session=session)])
    targets = tmp_path / "targets.txt"
    targets.write_text("quota.example.test\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["enrich", "batch", "--targets", str(targets), "--out", str(tmp_path / "out"), "--providers", "hunter"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["estimated_requests"] == 2
    assert not session.calls and not quota.quota_path().exists()


def test_new_case_output_and_no_resume_cannot_reset_account(tmp_path, monkeypatch):
    session = Session(account(10))
    monkeypatch.setattr("fxapk.core.registry.discover_enrichers", lambda: [HunterPassiveEnricher(session=session)])
    targets = tmp_path / "targets.txt"
    targets.write_text("quota.example.test\n", encoding="utf-8")
    for index in range(2):
        out = tmp_path / str(index)
        result = CliRunner().invoke(app, ["enrich", "batch", "--targets", str(targets), "--out", str(out),
            "--providers", "hunter", "--no-dry-run", "--no-resume", "--case-id", f"fixture-{index}"])
        assert result.exit_code == 0, result.output
        rows = [json.loads(line) for line in (out / "enrich.ndjson").read_text(encoding="utf-8").splitlines()]
        assert rows[0]["source_status"]["hunter"]["status"] == ("no_record" if index == 0 else "skipped")
    assert sum(url.endswith("/search") for url, _ in session.calls) == 1
    assert used() == 500


def test_high_concurrency_multi_round_no_store_unavailable(tmp_path, monkeypatch):
    """Multi-round high thread contention must never hit transient NTFS lock/SQLite failures."""
    for round_idx in range(3):
        monkeypatch.setenv(
            "FXAPK_HUNTER_QUOTA_DB",
            str(tmp_path / f"stress-round-{round_idx}.sqlite3"),
        )

        def _query(_: int) -> tuple[str, str | None]:
            result, _ = run()
            return result.data["_source_status"], result.data.get("_error_type")

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(_query, range(60)))

        statuses = [status for status, _ in outcomes]
        errors = [err for _, err in outcomes if err is not None]
        assert "failed" not in statuses, f"round {round_idx} had failures: {outcomes}"
        assert "hunter_quota_store_unavailable" not in errors
        assert statuses.count("no_record") == 50
        assert statuses.count("skipped") == 10
        assert used() == 500


def test_lock_retries_transient_permission_error_and_fails_fast_on_dir(tmp_path, monkeypatch):
    lock_file = tmp_path / "transient.lock"
    real_open = quota.Path.open
    attempts = 0

    def flaky_open(self, *args, **kwargs):
        nonlocal attempts
        if self == lock_file and attempts < 2:
            attempts += 1
            raise PermissionError("simulated transient NTFS sharing violation")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(quota.Path, "open", flaky_open)
    with quota._lock(lock_file):
        assert attempts == 2

    lock_dir = tmp_path / "dir_as_lock"
    lock_dir.mkdir()
    with pytest.raises((PermissionError, IsADirectoryError)):
        with quota._lock(lock_dir):
            pass


@pytest.mark.wallclock
def test_readonly_and_permanent_permission_error_fail_fast_as_store_unavailable(
    tmp_path, monkeypatch
):
    import stat
    import time

    # 1. Explicitly read-only lock file must fail fast (<2s) into hunter_quota_store_unavailable.
    db_path = tmp_path / "readonly-quota.sqlite3"
    lock_file = db_path.with_suffix(".lock")
    lock_file.write_bytes(b"\0")
    os.chmod(lock_file, stat.S_IREAD)
    monkeypatch.setenv("FXAPK_HUNTER_QUOTA_DB", str(db_path))
    try:
        t0 = time.monotonic()
        with pytest.raises(PermissionError):
            with quota._lock(lock_file):
                pass
        assert time.monotonic() - t0 < 2.0

        t1 = time.monotonic()
        with pytest.raises(quota.HunterQuotaError) as exc_info:
            with quota.quota_store():
                pass
        assert time.monotonic() - t1 < 2.0
        assert exc_info.value.category == "hunter_quota_store_unavailable"
    finally:
        os.chmod(lock_file, stat.S_IREAD | stat.S_IWRITE)

    # 2. Permanent PermissionError (e.g. NTFS ACL denial on non-readonly path) must exhaust
    #    the short open retry window (<2s) and map to hunter_quota_store_unavailable, not timeout.
    acl_db = tmp_path / "acl-denied.sqlite3"
    acl_lock = acl_db.with_suffix(".lock")
    real_open = quota.Path.open

    def always_denied(self, *args, **kwargs):
        if self == acl_lock:
            raise PermissionError("simulated permanent ACL denial")
        return real_open(self, *args, **kwargs)

    monkeypatch.setenv("FXAPK_HUNTER_QUOTA_DB", str(acl_db))
    monkeypatch.setattr(quota.Path, "open", always_denied)
    t2 = time.monotonic()
    with pytest.raises(quota.HunterQuotaError) as acl_exc:
        with quota.quota_store():
            pass
    assert time.monotonic() - t2 < 2.0
    assert acl_exc.value.category == "hunter_quota_store_unavailable"


@pytest.mark.parametrize("phone", ["138****0000", "+86138****0000", "1380013****"])
def test_masked_account_phone_is_a_usable_account_identity(phone):
    """平台只返回打码手机号时仍能识别账号并记账；打码值本身不落库、不进回执。"""
    session = Session(account(phone=phone))
    result, receipt = run(session)
    assert result.data["_source_status"] == "no_record"
    assert len(session.calls) == 2
    assert used() == 10
    assert phone not in json.dumps(receipt)
    assert phone.encode() not in quota.quota_path().read_bytes()


def test_account_fingerprint_is_stable_per_identity_and_unchanged_for_full_numbers():
    """同一打码值得到同一指纹、不同打码值互不相同；完整手机号的指纹算法不变（已有配额库继续可用）。"""
    import hashlib

    full = quota.account_balance(account(phone="10000000000"))[0]
    assert full == hashlib.sha256(b"hunter-personal:10000000000").hexdigest()
    masked = quota.account_balance(account(phone=" 138****0000 "))[0]
    assert masked == hashlib.sha256(b"hunter-personal:138****0000").hexdigest()
    assert masked == quota.account_balance(account(phone="138****0000"))[0]
    assert len({full, masked, quota.account_balance(account(phone="139****0000"))[0]}) == 3


@pytest.mark.parametrize("phone", ["***********", "13*********", "138****", "138****0000****1", "138 **** 0000", "abc****0000"])
def test_identity_without_enough_visible_digits_or_phone_shape_is_unknown(phone):
    """全部打码、可见数字不足 4 位、长度或字符不符合手机号形态的值都不算账号标识。"""
    with pytest.raises(quota.HunterQuotaError) as error:
        quota.account_balance(account(phone=phone))
    assert error.value.category == "hunter_account_identity_unknown"
    session = Session(account(phone=phone))
    assert run(session)[0].data["_source_status"] == "failed"
    assert len(session.calls) == 1


def test_owner_only_mode_strips_everything_but_owner_read_write():
    assert quota._owner_only_mode(0o100644) == 0o600
    assert quota._owner_only_mode(0o664) == 0o600
    assert quota._owner_only_mode(0o755) == 0o600
    assert quota._owner_only_mode(0o600) == 0o600
    assert quota._owner_only_mode(0o400) == 0o400
    assert quota._owner_only_mode(0o040) == 0


def test_restrict_to_owner_only_tightens_and_never_adds_bits(tmp_path, monkeypatch):
    """权限收紧的判定逻辑（用替身 os 驱动，任何平台都能跑）：POSIX 上新建文件用独占创建加 0600；文件已存在时不重新打开、只减不加（只读的 0444 也收紧成 0400）；目录等非普通文件不改权限、直接报错；非 POSIX 不动。"""
    from types import SimpleNamespace

    calls: list[tuple] = []
    state = {"mode": 0o100600, "exists": False}

    def _open(path, flags, mode=0o777):
        calls.append(("open", flags, mode))
        if state["exists"]:
            raise FileExistsError(path)
        return 99

    def _fake_os(name: str) -> SimpleNamespace:
        return SimpleNamespace(
            name=name, O_RDWR=os.O_RDWR, O_CREAT=os.O_CREAT, O_EXCL=os.O_EXCL,
            open=_open,
            close=lambda fd: calls.append(("close", fd)),
            stat=lambda path: SimpleNamespace(st_mode=state["mode"]),
            chmod=lambda path, mode: calls.append(("chmod", mode)),
        )

    target = tmp_path / "quota.sqlite3"
    exclusive = ("open", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    monkeypatch.setattr(quota, "os", _fake_os("posix"))
    quota._restrict_to_owner(target, create=True)
    assert calls == [exclusive, ("close", 99)]
    state["exists"] = True
    for mode, expected in ((0o100644, [("chmod", 0o600)]), (0o100444, [("chmod", 0o400)]),
                           (0o100755, [("chmod", 0o600)]), (0o100600, []), (0o100400, [])):
        for create in (True, False):
            calls.clear()
            state["mode"] = mode
            quota._restrict_to_owner(target, create=create)
            assert calls == ([exclusive] if create else []) + expected
    for mode in (0o040755, 0o010644):
        for create in (True, False):
            calls.clear()
            state["mode"] = mode
            with pytest.raises(OSError) as error:
                quota._restrict_to_owner(target, create=create)
            assert type(error.value) is OSError
            assert calls == ([exclusive] if create else [])
    calls.clear()
    state["mode"] = 0o100666
    monkeypatch.setattr(quota, "os", _fake_os("nt"))
    quota._restrict_to_owner(target, create=True)
    assert calls == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX 权限位只在 POSIX 文件系统上可验证")
def test_quota_store_files_are_owner_only_on_posix(tmp_path, monkeypatch):
    """配额库与锁文件创建即为 0600；已存在且权限更宽的文件在下次使用时被收紧。"""
    import stat

    db_path = tmp_path / "private" / "quota.sqlite3"
    lock_path = db_path.with_suffix(".lock")
    monkeypatch.setenv("FXAPK_HUNTER_QUOTA_DB", str(db_path))
    previous = os.umask(0o022)
    try:
        assert run()[0].data["_source_status"] == "no_record"
        assert stat.S_IMODE(os.stat(db_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(lock_path).st_mode) == 0o600
        os.chmod(db_path, 0o644)
        os.chmod(lock_path, 0o664)
        assert run()[0].data["_source_status"] == "no_record"
        assert stat.S_IMODE(os.stat(db_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(lock_path).st_mode) == 0o600
        os.chmod(lock_path, 0o444)
        quota._restrict_to_owner(lock_path, create=True)
        assert stat.S_IMODE(os.stat(lock_path).st_mode) == 0o400
        folder = tmp_path / "private" / "folder"
        folder.mkdir(mode=0o755)
        with pytest.raises(OSError):
            quota._restrict_to_owner(folder, create=True)
        assert stat.S_IMODE(os.stat(folder).st_mode) == 0o755
    finally:
        os.umask(previous)


def test_quota_store_restricts_lock_file_then_database_before_use(monkeypatch):
    """接线：每次打开配额库都先以“可新建”方式处理锁文件（此时锁文件还没有被创建或打开）、再同样处理数据库文件，然后才连接数据库。"""
    calls: list[tuple] = []
    monkeypatch.setattr(
        quota, "_restrict_to_owner",
        lambda path, *, create=False: calls.append((path.name, create, path.exists())),
    )
    real_connect = sqlite3.connect

    def _connect(path, *args, **kwargs):
        calls.append(("connect",))
        return real_connect(path, *args, **kwargs)

    monkeypatch.setattr(quota.sqlite3, "connect", _connect)
    with quota.quota_store():
        pass
    assert calls == [("quota.lock", True, False), ("quota.sqlite3", True, False), ("connect",)]
