## 更新说明

本次发行版本为 **$tag**。功能变更、兼容要求与能力边界见[版本记录](https://github.com/$repository/blob/$tag/CHANGELOG.md)和[中文项目首页](https://github.com/$repository/blob/$tag/README.md)。发布说明默认使用中文；命令、版本号与接口标识符保持原样。

### 本版变更

$changes

## 安装包

核心 **fxapk $core_version** 提供 wheel 与源码归档，并由本流程发布到 PyPI。可选插件均为独立版本，仅通过本页附件分发，不发布到 PyPI：**fxapk-android-ui $plugin_version**（Android CLI 与 adb 自备；真机 `auto`/`capture` 默认惰性启用，离线命令零开销）、**fxapk-rea $rea_version**（安装后默认按命令懒加载启用，可用 `FXAPK_DISABLE_REA=1` 或 `--disable-rea` 显式关闭；`trace` 另装 `[trace]` extra）、**fxapk-asc $asc_version**（`fxapk dex` 隔离 worker，macOS 上以 `memory_limit_unavailable` 拒绝执行）、**fxapk-flutter $flutter_version**（离线 Flutter AOT 静态分析：完整反汇编分析仅限 Android ARM64 `libapp.so`，须自备本地 Blutter 可执行文件与固定 Docker 镜像；`analyze --flutter auto` 免 Docker 静态回退（`mode="aot_static_only"`）同时支持 Android ARM64 `libapp.so` 已核验 Dart 3.2.6–3.12.2 压缩指针快照簇的 UTF-16LE/ASCII 提取，以及配对 iOS `.ipa` 内 `Frameworks/App.framework/App` Mach-O isolate 快照与 Windows 桌面便携 `.zip` 内 `<root>/data/app.so`（配对 `<root>/flutter_windows.dll`）的有界启发式静态完整 URL 与中文业务词候选提取；分析不拉取镜像、不编译、不执行样本，查询与证据包未脱敏，静态候选与 URL 字面量不是实际网络传输证据）、**fxapk-hermes $hermes_version**（离线 Hermes v84–v99 字节码静态字符串检查：通过 `python -I` 隔离子进程运行，`analyze` 默认 `--hermes auto` 在 Android APK、Split（`.xapk`/`.apks`）与 iOS `.ipa` 检测到 HBC 字节码时自动静态提取，产出 host-only 元数据与 `digest` 计数/缺口投影，并在本地报告保留完整 URL 及伴生域名/IP `derived-hermes` 静态候选，`runtime_observed=false`，不执行字节码且严格隔离于直接证据与自动联网富化）、**fxapk-mcp $mcp_version**（本机只读 MCP stdio 服务，启动需显式 `--corpus-root`，无网络、无写入，暴露 8 个只读脱敏工具（`corpus_match`、`evidence_slice`、`blocked_claims`、`five_layer_attribution`、`provider_roles`、`evidenced_actionability`、`subpoena_receipts`、`decode_provenance`）；建议搭配同源核心，缺少所需 API 或报告证据时对应视图可能返回 `unavailable`，不提升闭环状态）、**fxapk-ebpf $ebpf_version**（安装后默认按命令懒加载启用，可用 `FXAPK_DISABLE_EBPF=1` 或 `--disable-ebpf` 显式关闭；`capabilities` 与 `locate-offsets` 为纯离线零子进程 BoringSSL / Flutter / Cronet ELF uprobe 静态偏移核验，无法确认时返回 `offset_unverified`，显式 `ebpf collect` 须授权 Root 真机执行）。核心要求 Python $requires_python，插件要求以其包元数据为准。

```bash
python -m pip install "fxapk==$core_version"
python -m pip install ./fxapk_android_ui-$plugin_version-py3-none-any.whl
python -m pip install ./fxapk_rea-$rea_version-py3-none-any.whl
python -m pip install ./fxapk_asc-$asc_version-py3-none-any.whl
python -m pip install ./fxapk_flutter-$flutter_version-py3-none-any.whl
python -m pip install ./fxapk_hermes-$hermes_version-py3-none-any.whl
python -m pip install ./fxapk_mcp-$mcp_version-py3-none-any.whl
python -m pip install ./fxapk_ebpf-$ebpf_version-py3-none-any.whl
fxapk --version
fxapk ui --help
fxapk rea --help
fxapk ebpf --help
fxapk dex --help
fxapk flutter --help
fxapk hermes --help
fxapk-mcp --help
```

以上命令在下载附件所在目录执行；仅安装需要的插件即可。已安装的 REA 与 eBPF 插件默认按命令懒加载启用
（核心冷启动与 `fxapk --version` 零插件导入）；如需显式关闭，可传入 `--disable-rea` / `--disable-ebpf` 或为该进程设置 `FXAPK_DISABLE_REA=1` / `FXAPK_DISABLE_EBPF=1`。
`trace` 的可选依赖可通过
`python -m pip install "./fxapk_rea-$rea_version-py3-none-any.whl[trace]"` 安装。
插件不会自动启动浏览器或未经授权发起设备改动。本页附件含 8 个发行包（核心与 7 个可选插件）共 16 份归档与 `SHA256SUMS.txt`；插件归档不含 Blutter 可执行文件或 Docker 镜像，Flutter 分析也不会自动拉取或构建它们。

定点复核可另装 `python -m pip install "fxapk[review]==$core_version"`，包含 pyelftools、Capstone、cryptography 和 Unicorn。`intake-fetch` 仍需兼容的独立 fxfetch CLI；JADX、adb 与所选后端的 Frida 须自备。命令、状态与范围见[离线复核](https://github.com/$repository/blob/$tag/OFFLINE-REVIEW.md)和[恢复链](https://github.com/$repository/blob/$tag/RECOVERY-PIPELINE.md)。这些入口不自动完成案件闭环或正式 PDF/XLSX 发布。

安装前用附件 `SHA256SUMS.txt` 核对全部归档。它们不是完整离线依赖包，安装可能下载声明依赖。许可见各归档内的 MIT 声明，第三方工具和依赖遵循各自许可。[安卓 UI 指南](https://github.com/$repository/blob/$tag/ANDROID-UI.md)。

## 来源与使用边界

本版标签对应提交 [`$commit`](https://github.com/$repository/commit/$commit)。验证范围以该提交的 CI、版本契约和实际发布结果为准，不据流程成功宣称真机或服务商账户已验收。

设备操作与第三方查询须在对应授权内执行；真机 `auto`/`capture` 默认惰性启用已安装的 `fxapk-android-ui`（纯离线命令零插件开销，可用 `--no-android-ui` 关闭）。截图、布局、报告与诊断可能含敏感原值，`digest` 的有限脱敏不保证这些材料可直接外发。账户额度和权限以实际来源回执为准。
