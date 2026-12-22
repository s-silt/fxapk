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

**2.8 新增：**统一 `fxapk analyze` 跨平台纯标准库静态分析（非 Android 样本零 `adb` 探测，本地报告与文书保留原值，#411）：新增 iOS（`.ipa`/`.app`/Mach-O/描述文件，#412）、Windows PE32/PE32+（.NET/Go/Rust/Electron ASAR/PyInstaller/Authenticode，#413），以及 Windows `.msi`（MS-CFB v3/v4、MSI 表、CAB `NONE`/`MSZIP`、`\x05DigitalSignature`）、便携 `.zip`、`.lnk`/`.url` 快捷方式与同目录伴生 DLL 侧载检测（`WIN-DLL-SIDELOADING-PAIR` / `WIN-MSI-CUSTOM-ACTION-SCRIPT` / `WIN-LNK-SUSPICIOUS-LAUNCH`，#414）。详见[更新记录](CHANGELOG.md#280)。

**2.7 新增：**Frida 17 全栈兼容与 Android 16 KB 页/ELF 对齐；跨端 WebRTC/RTC 接管与商业音视频 AppID/TURN 分析器；Dead-Drop（T1481.001）与 HTML 剥离、DoH/TXT 动态引导发现及 `uni-app x` DEX 回退提取；纯标准库 DEX 字符串反混淆与 Root `eCapture` 零注入 TLS/QUIC 采集后端；被动 `JA4S`/`JA4X`（TCP 多段握手重组与 QUIC `server in` Initial 解密，严禁伪造 TLS 1.3/QUIC 证书指纹、保持 `evidence-admission/1` 索引兼容）与授权主动 TLS 1.3/QUIC 服务端指纹核验（`wrap_bio` 拒连形态、单包 QUIC Initial 与 SNI 差分比对）。详见[更新记录](CHANGELOG.md#270)。

## 文档入口

- **使用与环境**：[USAGE.md](https://github.com/s-silt/fxapk/blob/master/USAGE.md) · [工具准备](https://github.com/s-silt/fxapk/blob/master/tools/TOOLCHAIN.md) · [AI 操作指南](https://github.com/s-silt/fxapk/blob/master/AGENTS.md)
- **证据与工作流**：[证据归档](https://github.com/s-silt/fxapk/blob/master/EVIDENCE-ARCHIVE.md) · [离线复核](https://github.com/s-silt/fxapk/blob/master/OFFLINE-REVIEW.md) · [定点恢复](https://github.com/s-silt/fxapk/blob/master/RECOVERY-PIPELINE.md) · [报告前工作流](https://github.com/s-silt/fxapk/blob/master/PRE-REPORT-WORKFLOW.md)
- **插件与配套**：[可选插件与配套工具](https://github.com/s-silt/fxapk/blob/master/COMPANION-TOOLS.md) · [fxapk-hermes](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-hermes/README.md) · [fxapk-mcp](https://github.com/s-silt/fxapk/blob/master/plugins/fxapk-mcp/README.md)
- **项目与声明**：[开发架构](https://github.com/s-silt/fxapk/blob/master/ARCHITECTURE.md) · [开发约定与流程](https://github.com/s-silt/fxapk/blob/master/DEVELOPMENT.md) · [更新记录](https://github.com/s-silt/fxapk/blob/master/CHANGELOG.md) · [第三方声明](https://github.com/s-silt/fxapk/blob/master/fxapk/rules/THIRD_PARTY_NOTICES.md)

## 安全与隐私

不加 `--offline` 运行 `analyze` 可能发起对外网络查询；设备相关操作需先取得对应授权。`digest` 仅作有限脱敏，报告、导出及归档等输出仍可能包含原值，详见[隐私边界](USAGE.md#隐私与输出)。工具产物仅供辅助复核，正式结论前请务必回查原始证据。
