"""config-chain 数据契约：远程配置对象候选 + 下载解码后的配置制品。

两者都是 frozen dataclass（确定性、可进 corpus 索引）。``RemoteConfigCandidate`` 由被动发现
（``discover``）产出；``ConfigArtifact`` 由授权档下载+多层解码产出（slice-1b 填充，此处先定契约）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

#: Hard upper bound (5 MiB) for any single config blob input or decoded output.
HARD_MAX_BLOB_BYTES = 5 * 1024 * 1024
#: Hard upper bound on BFS peel depth.
HARD_MAX_DEPTH = 5
#: Hard upper bound on frontier width per BFS depth.
HARD_MAX_FRONTIER = 24
#: Hard upper bound on branches emitted per node.
HARD_MAX_BRANCHES_PER_NODE = 12
#: Hard upper bound on total branches emitted across a decode run.
HARD_MAX_TOTAL_BRANCHES = 64
#: Hard upper bound on distinct nodes visited across a decode run.
HARD_MAX_NODES_VISITED = 64
#: Hard 32 MiB aggregate work limit, including separately charged terminal traversals.
HARD_MAX_WORK_BYTES = 32 * 1024 * 1024
#: Hard upper bound (16 MiB) on cumulative accepted output bytes across a decode run.
HARD_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
#: Hard upper bound on explicit crypto recipes evaluated per decode run.
HARD_MAX_RECIPES = 8
#: Hard upper bound on raw recipe entries inspected before stopping.
HARD_MAX_RAW_RECIPES = 64


def _clamp_cap(raw: int, ceiling: int) -> int:
    if isinstance(raw, bool):
        return 0
    return max(0, min(int(raw), ceiling))


@dataclass(frozen=True)
class DecodeBudget:
    """Aggregate resource limits for bounded offline config decoding."""

    max_blob_bytes: int = HARD_MAX_BLOB_BYTES
    max_depth: int = HARD_MAX_DEPTH
    max_frontier: int = HARD_MAX_FRONTIER
    max_branches_per_node: int = HARD_MAX_BRANCHES_PER_NODE
    max_total_branches: int = HARD_MAX_TOTAL_BRANCHES
    max_nodes_visited: int = HARD_MAX_NODES_VISITED
    max_work_bytes: int = HARD_MAX_WORK_BYTES
    max_output_bytes: int = HARD_MAX_OUTPUT_BYTES
    max_recipes: int = HARD_MAX_RECIPES

    def normalized(self) -> "DecodeBudget":
        """Clamp caller-supplied values to safe non-negative hard ceilings."""
        return DecodeBudget(
            max_blob_bytes=_clamp_cap(self.max_blob_bytes, HARD_MAX_BLOB_BYTES),
            max_depth=_clamp_cap(self.max_depth, HARD_MAX_DEPTH),
            max_frontier=_clamp_cap(self.max_frontier, HARD_MAX_FRONTIER),
            max_branches_per_node=_clamp_cap(
                self.max_branches_per_node, HARD_MAX_BRANCHES_PER_NODE
            ),
            max_total_branches=_clamp_cap(self.max_total_branches, HARD_MAX_TOTAL_BRANCHES),
            max_nodes_visited=_clamp_cap(self.max_nodes_visited, HARD_MAX_NODES_VISITED),
            max_work_bytes=_clamp_cap(self.max_work_bytes, HARD_MAX_WORK_BYTES),
            max_output_bytes=_clamp_cap(self.max_output_bytes, HARD_MAX_OUTPUT_BYTES),
            max_recipes=_clamp_cap(self.max_recipes, HARD_MAX_RECIPES),
        )


@dataclass(frozen=True)
class RemoteConfigCandidate:
    """一条**远程配置对象候选**：App 里硬编码/引用的、疑似运行时拉取的配置文件 URL。

    纯静态发现（被动、零网络）：命中对象存储/CDN host 家族，或"配置类对象后缀 + 配置类路径"双证即入选，
    ``reasons`` 记命中依据。授权档（slice-1b）据此清单下载 + 多层解码取动态域名/IP 池。
    """

    url: str
    host: str
    #: 对象存储/CDN 家族：aliyun-oss|tencent-cos|huawei-obs|aws-s3|qiniu|http（非对象存储但命中配置双证）。
    store_kind: str
    object_path: str  # URL path（去 query/fragment），用于判后缀 + 下载定位
    reasons: tuple[str, ...]  # object-storage-host|config-like-ext|config-like-path
    source_ref: str  # 命中位置（如 dex-string[123]），进证据链


@dataclass(frozen=True)
class ConfigArtifact:
    """（slice-1b）下载并多层解码后的配置制品。先定契约，下载档填充。

    ``decode_chain`` 记成功的解码步序（如 ``("base64", "aes", "json")``）；``decoded=False`` 表示下到了
    字节但未能解成结构化配置（保留原始落盘供人工）。``domains``/``ips`` 是从解出的明文配置抽出的动态池。
    """

    source_url: str
    sha256: str
    size: int
    decoded: bool
    decode_chain: tuple[str, ...]
    domains: tuple[str, ...]
    ips: tuple[str, ...]
    stored_path: str | None  # reports/<sample_sha256>/remote_config/ 落盘路径
    fields: list[dict[str, str]] = field(default_factory=list)
    transforms: list[dict[str, Any]] = field(default_factory=list)
    material: dict[str, Any] = field(default_factory=lambda: {"complete": "unknown"})
    gaps: list[str] = field(default_factory=list)


__all__ = [
    "ConfigArtifact",
    "DecodeBudget",
    "HARD_MAX_BLOB_BYTES",
    "HARD_MAX_BRANCHES_PER_NODE",
    "HARD_MAX_DEPTH",
    "HARD_MAX_FRONTIER",
    "HARD_MAX_NODES_VISITED",
    "HARD_MAX_OUTPUT_BYTES",
    "HARD_MAX_RAW_RECIPES",
    "HARD_MAX_RECIPES",
    "HARD_MAX_TOTAL_BRANCHES",
    "HARD_MAX_WORK_BYTES",
    "RemoteConfigCandidate",
]
