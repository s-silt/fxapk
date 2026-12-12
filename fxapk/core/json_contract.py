"""Strict JSON primitives shared by persisted report/package boundaries."""

from __future__ import annotations

import math
from enum import Enum
from typing import Any, NoReturn, cast

from fxapk.core.redact import PublicDiagnosticError, register_public_diagnostic


class JsonContractErrorCode(str, Enum):
    """JSON 边界契约违例的稳定错误码。"""

    NON_FINITE_NUMBER = "non_finite_json_number"


_JSON_CONTRACT_MESSAGES: dict[JsonContractErrorCode, str] = {
    JsonContractErrorCode.NON_FINITE_NUMBER: "non-finite JSON number is not permitted",
}


class JsonContractError(ValueError, PublicDiagnosticError):
    """JSON 边界契约违例。

    **不回显 token**：触发它的 token 直接来自待解析的不可信 JSON，是典型的输入回显面
    （可能异常长、含特殊字符、用换行伪造日志行）。错误码已足以区分是哪条契约没过。
    构造器只收本模块枚举，文案由 code 重新生成（不读 ``args``）。
    仍是 ``ValueError`` 子类，``json.loads`` 的既有 ``except ValueError`` 调用点不受影响。
    """

    def __init__(self, code: JsonContractErrorCode) -> None:
        if type(code) is not JsonContractErrorCode:
            raise TypeError(f"code 必须是 JsonContractErrorCode，收到 {type(code).__name__}")
        self._code = code
        super().__init__(_JSON_CONTRACT_MESSAGES[code])

    @property
    def code(self) -> JsonContractErrorCode:
        return self._code

    @property
    def public_message(self) -> str:
        return _JSON_CONTRACT_MESSAGES[self._code]

    @property
    def diagnostic_code(self) -> str:
        return self._code.value


register_public_diagnostic(
    JsonContractError, lambda exc: cast(JsonContractError, exc).public_message
)


def reject_nonfinite_json_constant(token: str) -> NoReturn:
    """Reject Python's permissive NaN/Infinity extensions at a JSON boundary."""
    raise JsonContractError(JsonContractErrorCode.NON_FINITE_NUMBER)


def parse_finite_json_float(token: str) -> float:
    """Parse a JSON float while rejecting exponent overflow to infinity."""
    value = float(token)
    if not math.isfinite(value):
        reject_nonfinite_json_constant(token)
    return value


def validate_json_depth_and_no_surrogates(value: Any, max_depth: int) -> None:
    """Reject deeply nested containers and lone UTF-16 surrogates in JSON strings/keys."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, str):
            if not cur.isascii():
                try:
                    cur.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError("invalid_json") from exc
        elif isinstance(cur, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("invalid_json")
            for key, item in cur.items():
                if isinstance(key, str) and not key.isascii():
                    try:
                        key.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise ValueError("invalid_json") from exc
                stack.append((item, next_depth))
        elif isinstance(cur, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("invalid_json")
            for item in cur:
                stack.append((item, next_depth))


__all__ = [
    "JsonContractError",
    "JsonContractErrorCode",
    "parse_finite_json_float",
    "reject_nonfinite_json_constant",
    "validate_json_depth_and_no_surrogates",
]
