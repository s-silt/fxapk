# fxapk-ebpf

独立安装的可选 fxapk 静态偏移核验插件：面向 stripped BoringSSL / OpenSSL / Flutter / Cronet 原生共享库（`.so` 或 APK 内显式成员），提供纯离线只读 uprobe 挂载点静态偏移定位与 `ebpf_ingest` 对接回执。

## 默认关闭门控

- 安装后**默认保持关闭**，不会被 `fxapk` 导入、不会加载签名权重文件，也不会注册 CLI 子命令。
- 未启用时，`fxapk selfcheck` 对已安装的 `fxapk-ebpf` 报告 `disabled`（`ebpf_opt_in_required`）。
- 仅在明确需要离线偏移核验时，为当前进程显式设置环境变量 `FXAPK_ENABLE_EBPF=1`（PowerShell：`$env:FXAPK_ENABLE_EBPF='1'`；Linux/macOS：`FXAPK_ENABLE_EBPF=1 fxapk ebpf --help`）。
- **启用开关不代表真机挂载授权**：该开关仅注册本机离线只读 CLI 子命令，自动化代理不得擅自开启该开关，亦不得将其解释为内核探针或设备采集许可。

## 取证与安全边界

- **纯离线只读**：仅解析本地常规 ELF 文件（上限 128 MiB）或 APK（上限 256 MiB）中由 `--member lib/<abi>/<name>.so` 精确指定的单一常规成员，拒绝符号链接、目录重解析点与路径逃逸，不做整包解压。
- **签名库惰性加载与自校验**：内置 `ssl_uprobe_signatures.v1.json` 仅在实际执行子命令时按需加载，并强制核验文件 SHA-256（`6705589a0034b4532e2c75abc209c962d1dfb0a52ce4795ca4e1cd1d374cabe7`）、规范化载荷 SHA-256 与稳定摘要。
- **零误挂优先（Fail-Closed）**：支持 `arm64-v8a` 与 `armeabi-v7a`（ARM32 / Thumb-2）下的 `ssl_crypto_x509_session_verify_cert_chain`、`SSL_read`、`SSL_write`、`ssl_log_secret` 四个目标；只要锚点缺失、阈值不足、存在多候选歧义、映射冲突或扫描预算耗尽，一律严格返回 `offset_unverified`，绝不输出未核验的挂载偏移。
- **无设备与闭环副作用**：只输出静态偏移核验回执与 `fxapk.ebpf-events.v1`（`ebpf_ingest`）离线回灌对接元数据；绝不连接 `adb`、绝不加载 BPF 程序或下发内核 uprobe、绝不单独提升 `closure.status` 或生成阳性归属结论。

## 命令

```bash
FXAPK_ENABLE_EBPF=1 fxapk ebpf capabilities
FXAPK_ENABLE_EBPF=1 fxapk ebpf locate-offsets ./libssl.so
FXAPK_ENABLE_EBPF=1 fxapk ebpf locate-offsets ./sample.apk --member lib/arm64-v8a/libflutter.so --out ./out/uprobe-receipt.json
```

许可证见同目录 `LICENSE`（MIT）。本包仅通过 GitHub Release 附件分发，不单独发布至 PyPI。
