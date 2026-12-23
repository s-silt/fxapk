"""StageHub（PB-1）：阶段结果映射、取消语义、meta 写入核对与 pipeline 真入口接线。"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any

import pytest

from fxapk.core import enrichment, pipeline
from fxapk.core.hub import (
    StageCancelled,
    StageErrored,
    StageHub,
    StageNotRun,
    StageRan,
    StageRegistry,
    StageSpec,
    status_entry,
)
from fxapk.core.models import AnalysisConfig

_LOG = logging.getLogger("tests.stage_hub")


@dataclass
class _State:
    meta: dict[str, Any] = field(default_factory=dict)
    stage_status: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[Any] = field(default_factory=list)
    leads: list[Any] = field(default_factory=list)
    findings: list[Any] = field(default_factory=list)


def _hub(*specs: StageSpec) -> StageHub:
    keys = frozenset().union(*(s.writes_meta for s in specs))
    return StageHub(StageRegistry(specs, registered_meta_keys=keys | {"declared"}), _LOG)


def _noop(_state: _State) -> None:
    return None


def test_status_entry_keeps_the_pre_hub_shape() -> None:
    assert status_entry(StageRan("a")) == {"name": "a", "status": "ran"}
    assert list(status_entry(StageErrored("a", "E: x")) or {}) == ["name", "status", "error"]
    assert status_entry(StageCancelled("a")) is None
    assert status_entry(StageNotRun("a", "cancelled_at:b")) is None


def test_errors_are_isolated_and_published_with_type_and_message() -> None:
    hub, state = _hub(StageSpec("a"), StageSpec("b")), _State()

    def boom(_state: _State) -> None:
        raise ValueError("bad input")

    assert hub.run(state, "a", boom) == StageErrored("a", "ValueError: bad input")
    assert hub.run(state, "b", _noop) == StageRan("b")
    assert state.stage_status == [
        {"name": "a", "status": "error", "error": "ValueError: bad input"},
        {"name": "b", "status": "ran"},
    ]


def test_cancelled_stage_publishes_nothing_and_later_stages_never_run() -> None:
    hub, state = _hub(StageSpec("a"), StageSpec("b"), StageSpec("c")), _State()
    calls: list[str] = []

    def cancel(_state: _State) -> None:
        calls.append("b")
        raise KeyboardInterrupt

    def late(_state: _State) -> None:
        calls.append("c")

    hub.run(state, "a", _noop)
    with pytest.raises(KeyboardInterrupt):
        hub.run(state, "b", cancel)
    # 调用方吞掉取消后继续调用：hub 不执行、不发布，并再次发出取消。
    with pytest.raises(KeyboardInterrupt):
        hub.run(state, "c", late)
    assert calls == ["b"]
    assert state.stage_status == [{"name": "a", "status": "ran"}]
    assert [r.result for r in hub.records] == ["ran", "cancelled", "not_run"]
    assert hub.cancelled_at == "b"


def test_cancellation_inside_a_reentrant_log_handler_still_blocks_publication() -> None:
    """阶段异常日志里经同一 hub 嵌套取消（handler 吞掉异常）：外层阶段不得再发布 error 条目。"""
    hub = _hub(StageSpec("outer"), StageSpec("nested"))
    state = _State()

    def cancel(_state: _State) -> None:
        raise KeyboardInterrupt

    class Reentrant(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            if record.levelno >= logging.ERROR:
                try:
                    hub.run(state, "nested", cancel)
                except KeyboardInterrupt:
                    pass

    def boom(_state: _State) -> None:
        raise RuntimeError("x")

    handler = Reentrant()
    _LOG.addHandler(handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            hub.run(state, "outer", boom)
    finally:
        _LOG.removeHandler(handler)
    assert state.stage_status == []
    assert [(r.name, r.result) for r in hub.records] == [("nested", "cancelled"), ("outer", "cancelled")]


def test_cancellation_from_wait_interruptible_is_deterministic_with_events() -> None:
    """取消交错由 Event 控制：阶段进入可取消等待后，另一线程请求取消，阶段以取消结束。"""
    hub, state = _hub(StageSpec("enrich")), _State()
    waiting = threading.Event()

    def stage(_state: _State) -> None:
        with enrichment._interruptible_sleep():
            waiting.set()
            enrichment.wait_interruptible(30)
        _state.meta["declared"] = "late success"

    def canceller() -> None:
        assert waiting.wait(10)
        enrichment._request_cancel()

    worker = threading.Thread(target=canceller)
    worker.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            hub.run(state, "enrich", stage)
    finally:
        worker.join(10)
        enrichment._cancel_sleep.clear()
    assert state.stage_status == []
    assert "declared" not in state.meta
    assert hub.records[-1].result == "cancelled"


def test_undeclared_meta_write_is_logged_without_changing_the_result(caplog: pytest.LogCaptureFixture) -> None:
    untouched = {"same": True}
    meta = {"kept": 1, "replaced": [1], "untouched": untouched}
    hub, state = _hub(StageSpec("a", writes_meta=frozenset({"declared"}))), _State(meta=meta)

    def write(st: _State) -> None:
        st.meta["declared"] = 1
        st.meta["sneaky"] = 2
        st.meta["replaced"] = [1]  # 等值的新对象也是一次写入
        st.meta.pop("kept")

    with caplog.at_level(logging.WARNING, logger=_LOG.name):
        assert hub.run(state, "a", write) == StageRan("a")
    record = hub.records[-1]
    assert record.meta_written == ("declared", "kept", "replaced", "sneaky")
    assert record.meta_overreach == ("kept", "replaced", "sneaky")
    assert state.meta == {"replaced": [1], "untouched": untouched, "declared": 1, "sneaky": 2}
    assert state.stage_status == [{"name": "a", "status": "ran"}]
    assert "写入未声明的 meta 键：['kept', 'replaced', 'sneaky']" in caplog.text


def test_missing_required_output_is_logged_only_after_a_successful_run(caplog: pytest.LogCaptureFixture) -> None:
    spec = StageSpec("v", writes_meta=frozenset({"declared"}), required_outputs=frozenset({"declared"}))
    hub, state = _hub(spec), _State()

    def boom(_state: _State) -> None:
        raise RuntimeError("x")

    with caplog.at_level(logging.WARNING, logger=_LOG.name):
        hub.run(state, "v", _noop)
        hub.run(state, "v", boom)
    assert [r.missing_outputs for r in hub.records] == [("declared",), ()]
    assert caplog.text.count("缺少声明的产出 meta 键") == 1


def test_records_count_stage_inputs_and_outputs() -> None:
    hub, state = _hub(StageSpec("a")), _State(endpoints=[1], leads=[1, 2])

    def grow(st: _State) -> None:
        st.leads.append(3)
        st.findings.append("f")

    hub.run(state, "a", grow)
    assert hub.records[-1].as_dict()["counts_before"] == {"endpoints": 1, "leads": 2, "findings": 0}
    assert hub.records[-1].as_dict()["counts_after"] == {"endpoints": 1, "leads": 3, "findings": 1}


def test_registry_rejects_illegal_declarations() -> None:
    with pytest.raises(ValueError, match="declared twice"):
        StageRegistry((StageSpec("a"), StageSpec("a")), registered_meta_keys=frozenset())
    with pytest.raises(ValueError, match="unregistered meta keys"):
        StageRegistry((StageSpec("a", writes_meta=frozenset({"x"})),), registered_meta_keys=frozenset())
    with pytest.raises(ValueError, match="required_outputs not in writes_meta"):
        StageSpec("a", required_outputs=frozenset({"x"}))
    with pytest.raises(ValueError, match="stage_name_empty"):
        StageSpec("")
    with pytest.raises(KeyError):
        _hub(StageSpec("a")).run(_State(), "unknown", _noop)


def test_additive_exemption_is_carried_by_specs_with_the_original_members() -> None:
    additive = {name for name in pipeline.STAGES.names() if pipeline.STAGES[name].additive}
    assert additive == {"network_attribution", "control_chain", "asset_score", "judgment_ledger"}
    assert not pipeline.STAGES.is_additive("not-a-stage")


def test_pipeline_cancellation_stops_at_the_cancelled_stage(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    seen: list[pipeline._PipelineState] = []
    original = pipeline._init_pipeline_state

    def init(ctx: Any, config: AnalysisConfig) -> pipeline._PipelineState:
        state = original(ctx, config)
        seen.append(state)
        return state

    def cancel(_state: object) -> None:
        raise KeyboardInterrupt

    def must_not_run(_state: object) -> None:
        pytest.fail("stage after cancellation ran")

    monkeypatch.setattr(pipeline, "_init_pipeline_state", init)
    monkeypatch.setattr(pipeline, "_stage_enrich", cancel)
    monkeypatch.setattr(pipeline, "_stage_build_leads", must_not_run)
    with pytest.raises(KeyboardInterrupt):
        pipeline.run(fake_ctx, AnalysisConfig(online=False))
    (state,) = seen
    assert [s["name"] for s in state.stage_status][-1] == "remote_config_fetch"
    assert state.stage_hub.cancelled_at == "enrich"


def test_web_supplement_import_failure_stays_a_stage_error(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """web_supplement 在阶段内延迟导入：导入失败只记该阶段 error，其余阶段照跑。"""
    import sys

    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    monkeypatch.setitem(sys.modules, "fxapk.core.web_supplement", None)  # import 时抛 ImportError
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))
    statuses = {s["name"]: s["status"] for s in report.meta["stage_status"]}
    assert statuses["web_supplement"] == "error"
    assert statuses["judgment_ledger"] == "ran"


def test_synthetic_runs_stay_within_declared_meta_writes() -> None:
    """运行时核对：合成样本经真 pipeline 跑完，每个阶段的写入都在声明内、声明的产出都在。"""
    from tests.synthetic import snapshot

    hubs: list[StageHub] = []
    original = pipeline._init_pipeline_state

    def init(ctx: Any, config: AnalysisConfig) -> pipeline._PipelineState:
        state = original(ctx, config)
        hubs.append(state.stage_hub)
        return state

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pipeline, "_init_pipeline_state", init)
        snapshot.run_all()
    assert hubs, "no pipeline run observed"
    records = [record for hub in hubs for record in hub.records]
    assert len(records) == len(hubs) * len(pipeline.STAGES.names())
    assert [r for r in records if r.meta_overreach or r.missing_outputs] == []
