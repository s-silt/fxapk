# fxapk-hermes

独立安装的可选 fxapk 静态分析插件：对本地 Hermes 字节码文件（`.hbc`）、Android APK / Split（`.xapk`/`.apks`）内嵌 Hermes bundle（`assets/index.android.bundle`、`*.hbc`、`assets/**/*.bundle`）或 iOS `.ipa` 内嵌 Hermes bundle（`Payload/<App>.app/` 下的 `.jsbundle` / `.bundle` 与 `.hbc`）做**离线**字符串表静态候选提取。

## 性质

- 纯静态解析：只读本地常规文件二进制结构、长度/偏移/SHA-1 尾校验、UTF-16 2 字节对齐校验与有界字符串表扫描；**从不执行字节码**，无运行时、无探针、无网络、无反混淆。
- 隔离架构：解析在 `python -I` 隔离子进程（`fxapk_hermes.worker`）中执行，死线与输出大小有界（`run_owned`），宿主进程不解析不可信字节码结构。
- 表驱动支持 Hermes bytecode **v84–v99** 全系列 16 个版本的字符串表：
  - `v84–v86`：`SmallFuncHeader` 16 字节，`debugInfoOffset` 偏移 96（BigInt 字段引入前）。
  - `v87–v96`：`SmallFuncHeader` 16 字节，`debugInfoOffset` 偏移 104（BigInt 字段位于 64..72）。
  - `v97`：`SmallFuncHeader` 12 字节，`debugInfoOffset` 偏移 104（早于 v98 新增 `numStringSwitchImms`）。
  - `v98–v99`：`SmallFuncHeader` 12 字节，`debugInfoOffset` 偏移 108（compact debug，启用严格游程与溢出表顺序校验）。
  - `v84` 以下、`v100` 及以上、delta 变体（`DELTA_MAGIC`）、长度/SHA-1 尾校验失配、UTF-16 未对齐或非法代理项一律 fail-closed 并报告显式覆盖缺口（coverage gap），**不**猜测布局、不晋升证据。
- 默认 `auto` 接入流水线：`fxapk analyze` 默认开启 `--hermes auto`（覆盖 Android APK、Split `.xapk`/`.apks` 与 iOS `.ipa`，支持默认 `--online` 与 `--offline`，因 worker 始终在 `python -I` 离线运行，且产出的 `derived-hermes` 静态候选属于非直接证据，处于 `review` 准入档，绝不触发在线富化外发、不充当运行时或闭环证据）。对不含 Hermes 字节码的 APK 通过快速头预检直接跳过，零额外写入；传 `--hermes off` 可关闭，传 `--hermes required` 时若解析未完全成功则保留报告并退出码 4。
- Split 输入（`.xapk` / `.apks`）：流水线按 `split_bundle.file_sources` 选出含 HBC 的分包（最多扫 4 个，超出的记 `split_hermes_members_not_scanned`），重读外层容器并核对 `meta.sample_sha256`，再把各分包逐个暂存给隔离 worker（`expected_sha256` 为该分包的成员哈希）；回执与证据带 `container_sha256`（等于 `meta.sample_sha256`）与 `member_sha256`，其余已扫分包列在回执的 `additional_split_members`，证据各带自己所在分包的 `member_sha256`。拆包目录输入仍为 `single_apk_required`。
- CLI 子命令向后兼容：`fxapk hermes inspect <file>` 保持严格的 3 键 host-only 契约（`status` / `coverage_gap` / `endpoint_candidates`）；流水线内部通过 `inspect_local_rich`（`worker --rich`）提取经过滤的完整 `scheme://host:port/path?query` URL（仅剥离 `#fragment`，支持路径/查询中的可打印 Unicode，拒绝模板/printf/控制字符与 userinfo）、伴生 `domain`/`ip` 主机候选与静态功能线索，且 `digest` 投影始终仅保留计数与白名单缺口码、不输出原始 URL 或查询串。
- 流水线取值与产物字段：`auto` 与 `batch` 命令（`batch` 逐个调用 `auto.run`）的静态阶段与脱壳重分析固定 `auto`（均无 `--hermes` 选项）；`analyze --dynamic` 的静态阶段与脱壳重分析沿用同一 `--hermes` 取值（显式 `off` 不被重新启用）。流水线产出 host-only `hermes_analysis` 元数据（含 `endpoint_projection="full_url"` / `query_stripped=false`；未提取到 URL 候选或插件只返回主机时 `endpoint_projection` 为 `host_only`）；`derived-hermes` 静态候选（`runtime_observed=false`）生成 `review` 档 Lead，不晋级 SDK 常量或闭环。本插件不发布到 PyPI。

## 使用

在全新的 Python 3.11+ 虚拟环境中，从仓库根目录同时安装同一份源码的核心和插件。

```bash
python -m pip install . ./plugins/fxapk-hermes
fxapk hermes inspect local.hbc
fxapk analyze sample.apk --out rn-out
```

pip 可能联网下载依赖。离线安装需备齐构建和运行依赖，并将 pip 配置为仅使用本地来源。`analyze --offline` 只影响分析，不控制 pip。

## v98 / v99 复核

| HBC | npm `hermes-compiler` | Meta 格式定义（MIT） |
|---|---|---|
| 98 | `250829098.0.19` | [40b4c8d](https://github.com/facebook/hermes/blob/40b4c8d4e22ed2b9af46aba81aec3ca8aa5e169c/include/hermes/BCGen/HBC/BytecodeFileFormat.h) |
| 99 | `260318099.0.9` | [68272ab](https://github.com/facebook/hermes/blob/68272abc6b3079246c1972be443f595be07dde08/include/hermes/BCGen/HBC/BytecodeFileFormat.h) |

两版均为 12 字节小函数头，`debugInfoOffset` 位于文件偏移 108。仅核对字符串表所需的布局和边界，不验证指令语义。v100 等未核验版本仍拒绝。

v98/v99 按上述编译器核验：`StringKind.h` 要求游程非零，`ConsecutiveStringStorage.cpp` 按双字节对齐 UTF-16，`BytecodeStream.cpp` 按引用顺序逐项写入溢出表。长度 ≥255 **或**字节偏移 ≥2²³ 均可溢出；检查对齐的是最终字节偏移，不是表下标。

夹具源字节见 `tests/test_hermes_plugin.py::test_compact_compiler_output` 的 `source`。将其按 UTF-8、LF 写入 `fixture.js`，用对应 Windows x64 编译器运行 `hermesc -O -g0 -emit-binary -out fixture.hbc fixture.js`。各版独立编译两次，逐字节一致；SHA-256 见 `tests/fixtures/hermes_multi/sha256.json`，表顺序与 `-O -g0 -dump-bytecode fixture.js` 对照。未执行脚本或字节码，未分发编译器。

## 参考

- https://github.com/facebook/hermes/blob/static_h/include/hermes/BCGen/HBC/BytecodeFileFormat.h （MIT License, Meta Platforms, Inc. and affiliates）——本仓库按其文档化的版本化布局独立实现解析，不复制其代码。
