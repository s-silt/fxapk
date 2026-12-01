<h1 align="center">fxapk</h1>

<p align="center">
  APK 调证取证分析 CLI<br>
  <sub>从样本、流量和已有网页证据中整理线索，保留来源、覆盖范围与待核验事项。<br>工具产物支持复核，不替代原始证据与人工归属判断。</sub>
</p>

<p align="center"><strong>中文</strong> &nbsp;·&nbsp; <a href="README.en.md">English</a></p>
<p align="center">
  <a href="https://github.com/s-silt/fxapk/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/s-silt/fxapk/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/s-silt/fxapk/releases/latest">最新发布</a> &nbsp;·&nbsp; Python 3.11+ &nbsp;·&nbsp; <a href="LICENSE">MIT</a>
</p>

`fxapk` 从 APK、授权设备流量和已有网页材料中提取线索，记录来源、归属与覆盖缺口。提供 Python CLI，不提供 exe 或 GUI。

## 快速开始

```bash
python -m pip install fxapk
fxapk selfcheck --offline
fxapk analyze app.apk --offline --out out
fxapk digest out/app.json
```

静态分析不需要设备。`selfcheck --offline`（与 `--no-probe` 同效）跳过外部网络连通性与 `adb` 设备探测，仍检查本机可执行文件路径以及可选 Python extras / 插件的静态元数据存在性（不校验版本约束，不导入运行时）；离线分析（`analyze --offline`）不执行第三方被动归属富化与 `bgp_topology`。发行附件及校验和见[最新发布页](https://github.com/s-silt/fxapk/releases/latest)；源码安装、密钥配置与可选工具见 [USAGE.md](USAGE.md)。

本源码检出的可选 `fxapk[jadx]`（`python -m pip install ".[jadx]"`）安装 `tree-sitter` 与 `tree-sitter-java`（默认仍为正则，仅 API `structure_backend="tree_sitter"` 可选并带有限正则回退，无 CLI 参数）。离线静态能力与边界：受保护 Android 云候选仅离线提取、不验密且始终脱敏；有界离线 UniApp/DCloud 分析器只读约定目录且不采集敏感子树；离线服务商调证受理目录区分已核验官方参考与未核实线索；完整录制 ClientHello 的被动 JA4 仅作弱语料共享线索，不等于同一主体；本地 CDN/租户提示、被动 `bgp_topology` 路由拓扑及未核验源站候选复核摘要均不代表源站或运营者（核心 MIT，原始 PSL 数据单独适用 MPL-2.0，见 [fxapk/rules/THIRD_PARTY_NOTICES.md](fxapk/rules/THIRD_PARTY_NOTICES.md)）。正式 PyPI 仅发布核心包；可选插件均不上传 PyPI（无普通 PyPI 安装命令），其中 [fxapk-hermes](plugins/fxapk-hermes/README.md)（显式 `fxapk hermes inspect local.hbc`，离线 v89、`python -I` 有界静态提取、不自动扫描）与 [fxapk-mcp](plugins/fxapk-mcp/README.md)（本机只读 stdio 服务，启动需显式 `--corpus-root`，无联网、无写入，零写入只读复用经核验的派生 SQLite 索引并可回退权威 JSONL，暴露 `corpus_match`、`evidence_slice`、`blocked_claims`、`five_layer_attribution`、`provider_roles` 5 个只读工具，建议搭配同源 2.2.0 核心以使用完整 5 工具——在 2.1.0 核心上 `provider_roles` 返回 `unavailable`）已纳入计划中的 2.2.0 GitHub Release 附件打包与无发布演练范围（7 个发行包共 14 份归档及 `SHA256SUMS.txt`，演练仅验证不代表已打标签发布；也可按其 README 从源码安装）。

## 常用入口

| 任务 | 命令 |
| --- | --- |
| 分析已保存网页 | `fxapk analyze-web <目录> --out out` |
| 接入 fxfetch 任务包 | `fxapk intake-fetch <ZIP> --fxfetch <可信本机CLI> --out <新目录>` |
| 定点离线复核 | `fxapk evidence-review <清单> --out <新目录>` |
| 无损归档与校验 | `fxapk evidence pack <目录> --out evidence.zip` · `fxapk evidence verify evidence.zip` |
| 检查设备环境 | `fxapk doctor --no-fix` |

`analyze` 默认联网；`doctor` 默认修设备，`auto` 会安装并运行样本，均须对应授权。`digest` 仅有限脱敏，报告和归档可能保留原值，详见[隐私边界](USAGE.md#隐私与输出)；`digest` 与 `letters` 仅接受顶层 JSON 对象报告，非对象输入在输出前以退出码 1 拒绝。正式判断须回查原始证据；存储校验、分析完成、案件闭环与人工接受是独立状态。

## 文档

- [命令与参数](USAGE.md) · [AI 操作指南](AGENTS.md) · [工具准备](tools/TOOLCHAIN.md)
- [证据归档](EVIDENCE-ARCHIVE.md) · [离线复核](OFFLINE-REVIEW.md) · [定点恢复](RECOVERY-PIPELINE.md) · [报告前工作流](PRE-REPORT-WORKFLOW.md)
- [可选插件与配套工具](COMPANION-TOOLS.md) · [开发架构](ARCHITECTURE.md) · [更新记录](CHANGELOG.md)
