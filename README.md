# fxapk

跨平台调证取证分析 Python CLI：统一支持 Android（APK/XAPK/APKS）、iOS（`.ipa`/`.app`/Mach-O/描述文件）与 Windows（`.exe`/`.dll`/`.msi`/便携 `.zip`/目录）静态分析，以及授权设备流量与已有网页材料提取，保留来源、归属与覆盖缺口（不提供 exe 或 GUI）。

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

- **离线静态分析与摘要**：无需设备即可静态分析 Android、iOS 与 Windows 样本、检查本机环境并输出低 token `digest`，保留来源、归属链与覆盖缺口。
- **扩展证据与配套插件**：网页材料分析、无损证据归档、离线复核、离线回执链、授权设备采集及只读 MCP 投影等可选插件用法详见 [USAGE.md](https://github.com/s-silt/fxapk/blob/master/USAGE.md) 与配套指南。

**2.12 新增：**动态解析连接手机后默认打开只读 scrcpy 实时投屏（`--no-mirror` 关闭），`auto`、`capture`、`analyze --dynamic`、`batch`、`ui run-plan` 统一支持。详见[更新记录](CHANGELOG.md#2120)。

**2.11 新增：**离线专项 `upload-config` 上传配置解析（`analyze` 默认自动核查 APK/IPA），JADX 失败方法的原始 DEX 控制流与派生方法体复核，iOS 初始化入口 ARM64 离线仿真实参核验，以及 Windows x64 修复版 Unicorn 登记；macOS 上该专项标为不支持。详见[更新记录](CHANGELOG.md#2110)。

**2.10 新增：**源站核验错误页骨架印证与被动 TLS 证书模板家族反代聚簇（补齐 C3）、NRD 样本容器构建时间基准、Split（`.xapk`/`.apks`）多分包 Hermes 逐个扫描且特征候选并入类型研判、大体积 Go PE 识别与字符串扫描预算修正、单 APK 组件顺序确定性，以及发版基线对照工具 `tools/release_baseline_diff.py`；`meta.dex_decode_visibility` 不再包含 `deobf_elapsed_ms`。详见[更新记录](CHANGELOG.md#2100)。

**2.9 新增：**全栈有界解析与超大 `.ipa`/便携 `.zip` 隔离懒回读、`is_edge_layer` 五层归因防边缘污染、`StageHub` 与六大核心模块门面解耦；免凭据 `internetdb` 默认在线被动富化、`case close --incident-at` 被动 DNS 历史解析时间窗隔离（`historical_resolution_targets`）、`registration_age`（NRD）、`ct_related`、被动 `JA4S+JA4X` 反代簇、离线 `origin_check_plan`、`meta.closure.provider_routing` 五层服务商检索键与 `device_clock_skew_ms` 观测时间窗校准；Split（`.xapk`/`.apks`）Hermes 提取、Windows 桌面 `.zip` Flutter AOT 启发式静态回退、Unity IL2CPP 字面量解码、CompactDEX 共享字符串表与 `PT_DYNAMIC` 模拟、加密死信箱信封解密与 OkHttp WebSocket 帧观察；MSI 伴生 DLL 侧载与字符串提取、自解压覆盖缺口（`pe_installer_overlay_unextracted`）、`WIN-SCRIPT-PERSISTENCE` / PowerShell `-EncodedCommand` 解码、跨平台云凭据与 `IOS-PAYMENT-SCHEME-HIJACK`；`intake-fetch` 跨平台原包（APK/IPA/EXE/MSI/ZIP）离线接入与 `rea native` Mach-O 抽取；PE Authenticode 本地验签（`pe_static.authenticode_verification`）与三端同源强锚聚类（`platform_anchors`、`feature_schema_version` 1.4）。详见[更新记录](CHANGELOG.md#290)。

**2.8 新增：**统一 `fxapk analyze` 跨平台纯标准库静态分析（非 Android 样本零 `adb` 探测，本地报告与文书保留原值，#411）：新增 iOS（`.ipa`/`.app`/Mach-O/描述文件，#412）、Windows PE32/PE32+（.NET/Go/Rust/Electron ASAR/PyInstaller/Authenticode，#413），以及 Windows `.msi`（MS-CFB v3/v4、MSI 表、CAB `NONE`/`MSZIP`、`\x05DigitalSignature`）、便携 `.zip`、`.lnk`/`.url` 快捷方式与同目录伴生 DLL 侧载检测（`WIN-DLL-SIDELOADING-PAIR` / `WIN-MSI-CUSTOM-ACTION-SCRIPT` / `WIN-LNK-SUSPICIOUS-LAUNCH`，#414）。详见[更新记录](CHANGELOG.md#280)。

## 文档入口

- **使用与环境**：[USAGE.md](https://github.com/s-silt/fxapk/blob/master/USAGE.md) · [工具准备](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.md) · [AI 操作指南](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **证据与工作流**：[证据归档](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [离线复核](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [定点恢复](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [报告前工作流](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **插件与配套**：[可选插件与配套工具](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **项目与声明**：[开发架构](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [开发约定与流程](https://github.com/s-silt/fxapk/blob/master/DEVELOPMENT.md) · [更新记录](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [第三方声明](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## 安全与隐私

不加 `--offline` 运行 `analyze` 可能发起对外网络查询；设备相关操作需先取得对应授权。`digest` 仅作有限脱敏，报告、导出及归档等输出仍可能包含原值，详见[隐私边界](USAGE.md#隐私与输出)。工具产物仅供辅助复核，正式结论前请务必回查原始证据。
