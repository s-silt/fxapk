"""Owned-process boundary for native execution and recovered-code parsers."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from .common import MAX_BYTES, json_value, read_bytes, result


def main(*, direct_emulation_size: int | None = None) -> None:
    source, config, destination = map(Path, sys.argv[1:4])
    try:
        from loguru import logger
        logger.disable("androguard")
        config_limit, input_limit = 1024**2, MAX_BYTES
        if direct_emulation_size is not None:
            # The direct API accepts buffers larger than a manifest. Only the
            # trusted invocation, never a task field, selects this input budget.
            from .emulate import _VECTOR_JSON_BYTES
            config_limit += _VECTOR_JSON_BYTES
            # A large ELF may contain very little mapped data. Preserve the
            # exact caller byte bound separately from the guest mapping limit.
            input_limit = direct_emulation_size
        task = json_value(read_bytes(config, config_limit))
        # Never re-enter the public Windows dispatch path from an owned worker.
        if task["kind"] == "emulate":
            from .emulate import _review_in_worker as review
        elif direct_emulation_size is not None:
            raise ValueError("emulation_task_required")
        else:
            from .runner import REVIEWERS
            review = REVIEWERS[task["kind"]]
        data = read_bytes(source, input_limit)
        if direct_emulation_size is not None and len(data) != direct_emulation_size:
            raise ValueError("emulation_input_size_mismatch")
        detail = review(data, task)
    except ImportError:
        detail = result("unsupported", ["optional_dependency_unavailable"])
    except Exception as error:
        code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "review_worker_failed"
        detail = result("failed", [code], exception_type=type(error).__name__)
    destination.write_text(json.dumps(detail, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
