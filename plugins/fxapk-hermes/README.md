# fxapk-hermes

独立安装的可选 fxapk 静态分析插件：对显式指定的本地 Hermes 字节码文件（`.hbc`）做**离线**字符串表静态候选提取。

## 性质

- 纯静态解析：只读本地常规文件二进制结构、长度/偏移校验、有界字符串表扫描；**从不执行字节码**，无运行时、无探针、无网络、无反混淆。
- 隔离架构：解析在 `python -I` 隔离子进程（`fxapk_hermes.worker`）中执行，死线与输出大小有界（`run_owned`），宿主进程不解析不可信字节码结构。
- 支持 Hermes bytecode **v84、v89、v93、v94、v95、v96、v98、v99** 的字符串表，均有对应版本编译器生成的合成夹具。未列出的版本或校验和失配按显式覆盖缺口（coverage gap）报告，**不**猜测布局、不晋升证据。
- 产出仅为 **host-only 静态候选**（不含 scheme、路径或凭据，无运行时确认），不做密钥/凭据处理。
- 独立安装的可选插件：无环境变量开关，**不**自动参与 APK 静态分析流水线，仅在显式调用 CLI 子命令时运行。

## 使用

在全新的 Python 3.11+ 虚拟环境中，从仓库根目录同时安装同一份源码的核心和插件。旧版 wheel 即使版本号相同，也不保证支持 HBC v98/v99 或在分析 APK 时识别 React Native 默认路径下的 HBC。

```bash
python -m pip install . ./plugins/fxapk-hermes
fxapk hermes inspect local.hbc
```

pip 可能联网下载依赖。离线安装需备齐构建和运行依赖，并将 pip 配置为仅使用本地来源。`analyze --offline` 只影响分析，不控制 pip。

## v98 / v99 复核

| HBC | npm `hermes-compiler` | Meta 格式定义（MIT） |
|---|---|---|
| 98 | `250829098.0.19` | [40b4c8d](https://github.com/facebook/hermes/blob/40b4c8d4e22ed2b9af46aba81aec3ca8aa5e169c/include/hermes/BCGen/HBC/BytecodeFileFormat.h) |
| 99 | `260318099.0.9` | [68272ab](https://github.com/facebook/hermes/blob/68272abc6b3079246c1972be443f595be07dde08/include/hermes/BCGen/HBC/BytecodeFileFormat.h) |

两版均为 12 字节小函数头，`debugInfoOffset` 位于文件偏移 108。仅核对字符串表所需的布局和边界，不验证指令语义。v97、v100 等未核验版本仍拒绝。

仅 v98/v99 按上述编译器核验：`StringKind.h` 要求游程非零，`ConsecutiveStringStorage.cpp` 按双字节对齐 UTF-16，`BytecodeStream.cpp` 按引用顺序逐项写入溢出表。长度 ≥255 **或**字节偏移 ≥2²³ 均可溢出；检查对齐的是最终字节偏移，不是表下标。

夹具源字节见 `tests/test_hermes_plugin.py::test_compact_compiler_output` 的 `source`。将其按 UTF-8、LF 写入 `fixture.js`，用对应 Windows x64 编译器运行 `hermesc -O -g0 -emit-binary -out fixture.hbc fixture.js`。各版独立编译两次，逐字节一致；SHA-256 见 `tests/fixtures/hermes_multi/sha256.json`，表顺序与 `-O -g0 -dump-bytecode fixture.js` 对照。未执行脚本或字节码，未分发编译器。

## 参考

- https://github.com/facebook/hermes/blob/static_h/include/hermes/BCGen/HBC/BytecodeFileFormat.h （MIT License, Meta Platforms, Inc. and affiliates）——本仓库按其文档化的版本化布局独立实现解析，不复制其代码。
