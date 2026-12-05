# fxapk-hermes

独立安装的可选 fxapk 静态分析插件：对显式指定的本地 Hermes 字节码文件（`.hbc`）做**离线**字符串表静态候选提取。

## 性质

- 纯静态解析：只读本地常规文件二进制结构、长度/偏移校验、有界字符串表扫描；**从不执行字节码**，无运行时、无探针、无网络、无反混淆。
- 隔离架构：解析在 `python -I` 隔离子进程（`fxapk_hermes.worker`）中执行，死线与输出大小有界（`run_owned`），宿主进程不解析不可信字节码结构。
- 支持 Hermes bytecode **v84、v89、v93、v94、v95、v96** 的字符串表，并以对应版本编译器生成的 W0-B 合成夹具验证。未列出的版本或校验和失配按显式覆盖缺口（coverage gap）报告，**不**猜测布局、不晋升证据。
- 产出仅为 **host-only 静态候选**（不含 scheme、路径或凭据，无运行时确认），不做密钥/凭据处理。
- 独立安装的可选插件：无环境变量开关，**不**自动参与 APK 静态分析流水线，仅在显式调用 CLI 子命令时运行。

## 使用

```bash
python -m pip install ./dist/fxapk_hermes-0.1.0-py3-none-any.whl
fxapk hermes inspect local.hbc
```

## 参考

- https://github.com/facebook/hermes/blob/static_h/include/hermes/BCGen/HBC/BytecodeFileFormat.h （MIT License, Meta Platforms, Inc. and affiliates）——本仓库按其文档化的版本化布局独立实现解析，不复制其代码。
