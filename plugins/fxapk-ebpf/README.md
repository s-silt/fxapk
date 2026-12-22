# fxapk-ebpf

独立安装的可选 fxapk 静态偏移核验插件：面向 stripped BoringSSL / OpenSSL / Flutter / Cronet 原生共享库（`.so` 或 APK 内显式成员），提供纯离线只读 uprobe 挂载点静态偏移定位与 `ebpf_ingest` 对接回执。

## 默认启用与显式禁用

- 安装后**默认启用并按命令懒加载**：核心命令（`analyze` / `digest` / `--version` / `selfcheck`）冷启动不会导入 `fxapk-ebpf` 或加载签名权重文件；仅在调用 `fxapk ebpf ...` 时按需注册与加载。
- 默认情况下，`fxapk selfcheck` 对已安装的 `fxapk-ebpf` 报告 `ok`（仍保持零运行时导入）。
- 如需在特定进程禁用，可显式设置环境变量 `FXAPK_DISABLE_EBPF=1`、`FXAPK_ENABLE_EBPF=0` 或传入根参数 `--disable-ebpf`（此时 `selfcheck` 报告 `disabled` / `ebpf_disabled`，`fxapk ebpf ...` 退出码为 `2`）。
- **默认启用不代表真机挂载授权**：`capabilities` 与 `locate-offsets` 为 100% 纯离线零子进程静态偏移核验，不连接设备或下发探针；显式子命令 `fxapk ebpf collect` 仅在已授权 Root 真机上受控执行，默认不会自动运行。

## 取证与安全边界

- **纯离线只读**：仅解析本地常规 ELF 文件（上限 128 MiB）或 APK（上限 256 MiB）中由 `--member lib/<abi>/<name>.so` 精确指定的单一常规成员，拒绝符号链接、目录重解析点与路径逃逸，不做整包解压。
- **签名库惰性加载与自校验**：内置 `ssl_uprobe_signatures.v1.json` 仅在实际执行子命令时按需加载，并强制核验文件 SHA-256（`6705589a0034b4532e2c75abc209c962d1dfb0a52ce4795ca4e1cd1d374cabe7`）、规范化载荷 SHA-256 与稳定摘要。
- **零误挂优先（Fail-Closed）**：支持 `arm64-v8a` 与 `armeabi-v7a`（ARM32 / Thumb-2）下的 `ssl_crypto_x509_session_verify_cert_chain`、`SSL_read`、`SSL_write`、`ssl_log_secret` 四个目标，兼容 Android 15/16 `0x4000`（16 KB）ELF `PT_LOAD` 段对齐；只要锚点缺失、阈值不足、存在多候选歧义、映射冲突或扫描预算耗尽，一律严格返回 `offset_unverified`，绝不输出未核验的挂载偏移。
- **离线核验与受控实时采集边界**：`capabilities` 与 `locate-offsets` 保持纯离线零子进程，仅输出静态偏移核验回执与 `fxapk.ebpf-events.v1`（`ebpf_ingest`）离线回灌对接元数据，绝不连接 `adb` 或加载探针；显式 `fxapk ebpf collect --serial <S> --package <P> --out <jsonl>` 仅在已授权 Root 真机执行，仅输出无明文 `fxapk.ebpf-events.v1` JSONL：只有同时传入 `--apk` 与 `--member lib/<abi>/<name>.so` 时才会解析已核验偏移、经 `proctree.run_owned` 受控注册并在 `finally` 卸载 tracefs `uprobe_events`（探针在隔离实例 `tracefs/instances/fxapk_<nonce>` 中启用与读取，收尾依次关闭跟踪、移除实例、注销探针；超时与卸载失败记入回执 `gaps`；回执固定 `closure_status_effect="none"`）；省略任一或两者（或偏移未核验/设备侧 `.so` 未定位）时仍可返回 `status="ok"` 且 `registered_probes=[]`，仅采集 socket 快照。解读无 uprobe 事件前须先核对回执中的 `registered_probes`；绝不单独提升 `closure.status` 或生成阳性归属结论。
- **离线合并归因边界**：离线合并时仅对独占 5-tuple 双向非私网载荷开放归因并支持 5-tuple/UID 只读 PCAP 关联，单向/共享 5-tuple 保持 `review_only`。

## 命令

```bash
fxapk ebpf capabilities
fxapk ebpf locate-offsets ./libssl.so
fxapk ebpf locate-offsets ./sample.apk --member lib/arm64-v8a/libflutter.so --out ./out/uprobe-receipt.json
fxapk ebpf collect --serial <SERIAL> --package com.example.app --out ./out/ebpf-sockets.jsonl  # 仅 socket 快照（registered_probes=[]）
fxapk ebpf collect --serial <SERIAL> --package com.example.app --apk ./sample.apk --member lib/arm64-v8a/libflutter.so --out ./out/ebpf-events.jsonl  # 注册已核验 uprobe
```

许可证见同目录 `LICENSE`（MIT）。本包仅通过 GitHub Release 附件分发，不单独发布至 PyPI。
