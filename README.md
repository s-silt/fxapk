# fxapk

APK 调证取证分析 Python CLI：从样本、授权设备流量与已有网页材料提取线索，保留来源、归属与覆盖缺口（不提供 exe 或 GUI）。

**中文** · [English](https://github.com/s-silt/fxapk/blob/master/README.en.md) · [CI](https://github.com/s-silt/fxapk/actions/workflows/ci.yml) · [最新发布](https://github.com/s-silt/fxapk/releases/latest) · Python 3.11+ · [MIT](https://github.com/s-silt/fxapk/blob/master/LICENSE)

## 快速开始

```bash
python -m pip install fxapk
fxapk selfcheck --offline
fxapk analyze app.apk --offline --out out
fxapk digest out/app.json
```

仅核心包发布于 PyPI；可用可选插件 wheel（含 `fxapk-hermes` 与 `fxapk-mcp`）及校验和见 [GitHub Releases](https://github.com/s-silt/fxapk/releases/latest)。

## 核心工作流

- **离线静态分析与摘要**：无需设备即可分析 APK、检查本机环境并输出低 token `digest`，保留来源、归属链与覆盖缺口。
- **扩展证据与配套插件**：网页材料分析、无损证据归档、离线复核、离线回执链、授权设备采集及只读 MCP 投影等可选插件用法详见 [USAGE.md](https://github.com/s-silt/fxapk/blob/master/USAGE.md) 与配套指南。

**2.5 新增：**`analyze` 在常规被动静态含 JSON 输出（含默认在线与 `--offline`，不新增联网）时默认以独占不覆盖方式同目录写出 `digest.json`、`provider-plan.json` 及合格 `letters/` 草稿（仅落盘绝不发送；`--no-companion` 可关闭并恢复单报告覆盖，`--with-offline-artifacts` 仍兼容且与之互斥）；`--hermes auto|off|required`（默认 `auto`，安装可选 `fxapk-hermes` 插件且识别到 HBC 字节码时离线隔离子进程静态提取，兼容在线分析但不触发自动出网富化，显式指定时不与 `--dynamic` 同用）可产出 `hermes_analysis` 元数据、去查询脱敏的静态 `derived-hermes` URL/主机候选与摘要投影（`runtime_observed=false`，与直接证据隔离）；`analyze-web` 默认被动归属富化（`--offline` 关闭联网，`intake-fetch` 保持离线）；以及纯离线合成基准 `python -m tools.bench_corpus_recall`（不代表真实召回率）。详见[更新记录](CHANGELOG.md#250)。

## 文档入口

- **使用与环境**：[USAGE.md](https://github.com/s-silt/fxapk/blob/master/USAGE.md) · [工具准备](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.md) · [AI 操作指南](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **证据与工作流**：[证据归档](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [离线复核](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [定点恢复](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [报告前工作流](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **插件与配套**：[可选插件与配套工具](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **项目与声明**：[开发架构](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [更新记录](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [第三方声明](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## 安全与隐私

不加 `--offline` 运行 `analyze` 可能发起对外网络查询；设备相关操作需先取得对应授权。`digest` 仅作有限脱敏，报告、导出及归档等输出仍可能包含原值，详见[隐私边界](USAGE.md#隐私与输出)。工具产物仅供辅助复核，正式结论前请务必回查原始证据。
