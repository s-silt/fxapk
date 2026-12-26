"""Pipeline 阶段执行内核：阶段声明（``StageSpec``）、四种互斥的阶段结果与执行器（``StageHub``）。

``pipeline._run_stage`` 委托本模块执行一个阶段：计时、异常隔离、meta 写入核对与取消检查。
报告内容不变：``stage_status`` 条目仍只有 ``{"name", "status": "ran" | "error", "error"?}``。
取消与未执行只进日志和 ``StageHub.records``；计时、meta 写入核对、产出计数同样只进日志，
保持串行与并行结果逐字节一致。

取消语义：阶段内抛出 ``KeyboardInterrupt`` 即视为取消。被取消的阶段不发布条目，异常原样
上抛；同一 hub 此后拒绝执行任何阶段（记 ``StageNotRun`` 并再次抛出 ``KeyboardInterrupt``）。
阶段函数返回时若 hub 已在其执行期间记下取消（嵌套调用里被取消、外层吞掉了异常），该阶段
同样不发布、改记 ``StageCancelled`` 并抛出 ``KeyboardInterrupt``。因此取消生效后不会再发布
任何结果。一个 hub 只服务一次 pipeline 运行，阶段在同一线程内顺序执行。
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, assert_never


@dataclass(frozen=True)
class StageSpec:
    """一个 pipeline 阶段的静态声明。

    ``additive``：附加/纯视图阶段，故障只记 ``stage_status`` 供审计，不反哺 ``analysis_status``
    与 ``--strict`` 退出码。``writes_meta``：阶段获准写入的顶层 meta 键。``required_outputs``：
    阶段正常结束时必须存在的 meta 键，是 ``writes_meta`` 的子集。
    """

    name: str
    additive: bool = False
    writes_meta: frozenset[str] = frozenset()
    required_outputs: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("stage_name_empty")
        if not self.required_outputs <= self.writes_meta:
            missing = sorted(self.required_outputs - self.writes_meta)
            raise ValueError(f"stage {self.name!r} required_outputs not in writes_meta: {missing}")


@dataclass(frozen=True)
class StageRan:
    name: str


@dataclass(frozen=True)
class StageErrored:
    name: str
    error: str


@dataclass(frozen=True)
class StageCancelled:
    name: str


@dataclass(frozen=True)
class StageNotRun:
    name: str
    reason: str


StageResult = StageRan | StageErrored | StageCancelled | StageNotRun


def status_entry(result: StageResult) -> dict[str, str] | None:
    """阶段结果 → ``stage_status`` 条目；取消与未执行不发布（Phase B 不进报告）。"""
    match result:
        case StageRan(name=name):
            return {"name": name, "status": "ran"}
        case StageErrored(name=name, error=error):
            return {"name": name, "status": "error", "error": error}
        case StageCancelled() | StageNotRun():
            return None
        case _:
            assert_never(result)


def result_kind(result: StageResult) -> str:
    """日志与记录用的结果类别名。"""
    match result:
        case StageRan():
            return "ran"
        case StageErrored():
            return "error"
        case StageCancelled():
            return "cancelled"
        case StageNotRun():
            return "not_run"
        case _:
            assert_never(result)


class StageState(Protocol):
    """``StageHub`` 读写的阶段累积态字段。"""

    meta: dict[str, Any]
    stage_status: list[dict[str, Any]]
    endpoints: list[Any]
    leads: list[Any]
    findings: list[Any]


S = TypeVar("S", bound=StageState)


class StageRegistry:
    """全部阶段声明。构造时校验名字唯一、``writes_meta`` 均为已登记的 meta 键。"""

    def __init__(self, specs: Iterable[StageSpec], *, registered_meta_keys: frozenset[str]) -> None:
        by_name: dict[str, StageSpec] = {}
        for spec in specs:
            if spec.name in by_name:
                raise ValueError(f"stage {spec.name!r} declared twice")
            unknown = spec.writes_meta - registered_meta_keys
            if unknown:
                raise ValueError(f"stage {spec.name!r} writes unregistered meta keys: {sorted(unknown)}")
            by_name[spec.name] = spec
        self._specs: Mapping[str, StageSpec] = by_name

    def __getitem__(self, name: str) -> StageSpec:
        return self._specs[name]

    def __contains__(self, name: object) -> bool:
        return name in self._specs

    def names(self) -> tuple[str, ...]:
        return tuple(self._specs)

    def is_additive(self, name: str) -> bool:
        """未声明的名字按非附加处理：故障照常降级。"""
        spec = self._specs.get(name)
        return spec is not None and spec.additive


@dataclass(frozen=True)
class StageRecord:
    """一个阶段的运行记录：只进日志与 ``StageHub.records``，不进报告。"""

    name: str
    result: str
    elapsed_ms: int
    meta_written: tuple[str, ...]
    meta_overreach: tuple[str, ...]
    missing_outputs: tuple[str, ...]
    counts_before: tuple[int, int, int]
    counts_after: tuple[int, int, int]

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "result": self.result,
            "elapsed_ms": self.elapsed_ms,
            "meta_written": list(self.meta_written),
            "meta_overreach": list(self.meta_overreach),
            "missing_outputs": list(self.missing_outputs),
            "counts_before": dict(zip(_COUNT_FIELDS, self.counts_before, strict=True)),
            "counts_after": dict(zip(_COUNT_FIELDS, self.counts_after, strict=True)),
        }


_COUNT_FIELDS = ("endpoints", "leads", "findings")


def _counts(state: StageState) -> tuple[int, int, int]:
    return (len(state.endpoints), len(state.leads), len(state.findings))


def _written_keys(before: Mapping[str, object], after: Mapping[str, object]) -> frozenset[str]:
    """按对象身份判定新增、替换与删除的顶层键；值的原地修改不在此列。"""
    changed = {key for key, value in after.items() if key not in before or before[key] is not value}
    removed = {key for key in before if key not in after}
    return frozenset(changed | removed)


class StageHub:
    """一次 pipeline 运行的阶段执行器。取消后拒绝再执行任何阶段。"""

    def __init__(self, registry: StageRegistry, logger: logging.Logger) -> None:
        self._registry = registry
        self._logger = logger
        self._cancelled_at: str | None = None
        self.records: list[StageRecord] = []

    @property
    def cancelled_at(self) -> str | None:
        return self._cancelled_at

    def run(self, state: S, name: str, fn: Callable[[S], None]) -> StageResult:
        spec = self._registry[name]
        before = dict(state.meta)
        counts_before = _counts(state)
        t0 = time.perf_counter()
        if self._cancelled_at is not None:
            self._log(self._record(state, spec, StageNotRun(name, f"cancelled_at:{self._cancelled_at}"),
                                   before, counts_before, t0))
            raise KeyboardInterrupt
        try:
            fn(state)
        except KeyboardInterrupt:
            if self._cancelled_at is None:
                self._cancelled_at = name
            self._log(self._record(state, spec, StageCancelled(name), before, counts_before, t0))
            raise
        except Exception as exc:  # noqa: BLE001 — 阶段级兜底：记录后继续，绝不炸整条流水线
            self._logger.exception("pipeline 阶段异常：%s", name)
            result: StageResult = StageErrored(name, f"{type(exc).__name__}: {exc}")
        else:
            result = StageRan(name)
        # 发布前最后一次取消检查；此后到发布之间不调用任何外部代码（日志放在发布之后）。
        if self._cancelled_at is not None:
            self._log(self._record(state, spec, StageCancelled(name), before, counts_before, t0))
            raise KeyboardInterrupt
        record = self._record(state, spec, result, before, counts_before, t0)
        entry = status_entry(result)
        if entry is not None:
            state.stage_status.append(entry)
        self._log(record)
        return result

    def _record(
        self,
        state: StageState,
        spec: StageSpec,
        result: StageResult,
        before: Mapping[str, object],
        counts_before: tuple[int, int, int],
        t0: float,
    ) -> StageRecord:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        written = _written_keys(before, state.meta)
        overreach = tuple(sorted(written - spec.writes_meta))
        match result:
            case StageRan():
                missing = tuple(sorted(spec.required_outputs - state.meta.keys()))
            case StageErrored() | StageCancelled() | StageNotRun():
                missing = ()
            case _:
                assert_never(result)
        record = StageRecord(
            name=spec.name,
            result=result_kind(result),
            elapsed_ms=elapsed_ms,
            meta_written=tuple(sorted(written)),
            meta_overreach=overreach,
            missing_outputs=missing,
            counts_before=counts_before,
            counts_after=_counts(state),
        )
        self.records.append(record)
        return record

    def _log(self, record: StageRecord) -> None:
        self._logger.info(
            "pipeline 阶段 %s：%s（%dms）", record.name, record.result, record.elapsed_ms,
            extra={"stage_record": record.as_dict()},
        )
        if record.meta_overreach:
            self._logger.warning("pipeline 阶段 %s 写入未声明的 meta 键：%s", record.name, list(record.meta_overreach))
        if record.missing_outputs:
            self._logger.warning("pipeline 阶段 %s 缺少声明的产出 meta 键：%s", record.name, list(record.missing_outputs))
