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

**2.6 新增：**常驻单 FD Job Object 隔离解析会话、两遍有界流式二进制 AXML（抗垃圾字符串池膨胀）、五大核心分析器无损热循环加速与 ARSC 整型/布尔/XML 别名解析；本地报告与协查文书完整保留原始云/SaaS 凭据与带路径/查询参数 URL（默认有限脱敏严格收敛于 `digest` 与只读 `fxapk-mcp`）；`fxapk-hermes` 升级表驱动 v84–v99 且默认 `--hermes auto` 自动静态提取，`fxapk-flutter` 支持免 Docker 原生提取 Dart AOT UTF-16LE/ASCII 静态 URL 与中文业务词并接入 RD6 校准语料；落地离线 V2/V3/V3.1 验签与侧载双平面评估（`recognize sideload`）；已装 `fxapk-rea`/`fxapk-ebpf` 默认懒加载启用，支持授权源站实证确认、调证回执晋升、Root 真机自动旁路并表、内置 `--antidetect native`、包名模式 `recover-runtime` 与 `cryptography` 51 兼容。详见[更新记录](CHANGELOG.md#260)。

## 文档入口

- **使用与环境**：[USAGE.md](https://github.com/s-silt/fxapk/blob/master/USAGE.md) · [工具准备](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.md) · [AI 操作指南](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **证据与工作流**：[证据归档](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [离线复核](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [定点恢复](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [报告前工作流](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **插件与配套**：[可选插件与配套工具](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **项目与声明**：[开发架构](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [更新记录](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [第三方声明](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## 安全与隐私

不加 `--offline` 运行 `analyze` 可能发起对外网络查询；设备相关操作需先取得对应授权。`digest` 仅作有限脱敏，报告、导出及归档等输出仍可能包含原值，详见[隐私边界](USAGE.md#隐私与输出)。工具产物仅供辅助复核，正式结论前请务必回查原始证据。
