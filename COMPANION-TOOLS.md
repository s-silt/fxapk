# 内置能力、外部依赖与配套工具

*English: [COMPANION-TOOLS.en.md](COMPANION-TOOLS.en.md)*

fxapk 需要 Python 3.11+ 及 [pyproject.toml](pyproject.toml) 声明的运行依赖。
安装包含静态分析、报告、证据包、Phase-2 复核、富化适配器和内置探针；
第三方凭据、设备及外部可执行工具由使用者配置。

## 仓库提供什么

| 随包提供 | 仍需准备 |
| --- | --- |
| 静态分析器、规则、HTML/JSON、可选 PDF、CSV 和文书出口 | 检材；PDF 另需本机 Chrome/Edge/Chromium |
| `analyze`、`case close`、`enrich batch` 等入口的富化适配器 | 对应服务凭据、账户权益、查询授权及预算 |
| 动态编排与内置 hook；8 个 Frida 探针 | adb、root 设备、tcpdump，以及所选模式需要的 Frida/mitmproxy 等工具 |
| corpus、Phase-1 包与 Phase-2 CLI | 工作树外的案件/语料库目录；人工复核 |
| `intake-fetch`、`evidence-review`、`recover-runtime` 与恢复观察脚本 | 已保存材料、兼容 fxfetch CLI、`review` extra；JADX 和授权设备工具按任务准备 |

核心代码采用 MIT 许可；原始 PSL 数据单独适用 MPL-2.0，第三方声明见 [fxapk/rules/THIRD_PARTY_NOTICES.md](fxapk/rules/THIRD_PARTY_NOTICES.md)。本地 CDN 边缘或租户提示、被动 `bgp_topology` 路由拓扑及未核验源站候选复核摘要均不代表源站（Origin）或运营者；受保护云/SaaS 凭据候选仅做离线检测，不执行在线凭据验证；本地报告与文书保留 `provider:key=<原值>` 并路由至云厂商受文主体，默认 `digest` 与只读 `fxapk-mcp` 固定脱敏；有界离线 UniApp/DCloud 分析器（含编译态 `uni-app x` DEX 回退）在预算内遍历配置子树并保留完整 URL 路径与查询参数；离线厂商调证受理目录区分已核验官方参考与未核实线索；基于可用已录制握手的被动 `JA4`/`JA4S`/`JA4X` 仅作弱参考，弱重合不代表同一行为体。

内置探针位于 `fxapk/dynamic/frida_probes/`：`coldstart-config`、`objstore-config`、
`native-ssl`、`tls-keylog`、`sms-forward-outbound`、`mqtt-xmpp-im`、
`telegram-mtproto`、`push-c2-inbound`。其他探针、MCP 服务、自定义表格模板和消息桥接需自备。
包内脚本不等于主机工具或设备侧 frida-server 已安装，也不表示所有探针都会自动运行。

## 离线静态起步

```bash
python -m pip install "fxapk"
fxapk analyze app.apk --offline --out out
fxapk digest out/app.json
```

基础静态分析覆盖 Android、iOS 与 Windows 样本，不要求 JDK、设备或 API Key（非 Android 样本零 `adb` 探测）；依赖外部能力的分析器可能 skipped。
`analyze` 省略 `--offline` 时默认联网富化，会向第三方及 DNS 提交目标标识；常规被动静态 `analyze` 含 JSON 输出时（含默认在线与 `--offline`，不新增联网）默认以独占不覆盖方式于同一输出目录写出 `digest.json`、`provider-plan.json` 及合格 `letters/` 草稿（仅落盘，绝不发送；加 `--no-companion` 可关闭，`--with-offline-artifacts` 仍兼容且与之互斥）。
`analyze-web` 读取已保存的 HTML/JS/HAR，默认开启被动归属富化，加 `--offline` 关闭对外查询（绝不抓取样本 URL）；`intake-fetch` 保持纯离线。
离线合成基准 `python -m tools.bench_corpus_recall` 仅在临时目录生成合成夹具并向标准输出写出 JSON，不读取外部语料，不代表真实世界召回率。

## 在线富化与凭据

以 [.env.example](.env.example) 为配置变量清单，不把真实密钥写入公开文件。
普通分析按能力和端点门控调用基础富化；Shodan 等 `case_close_only` 深度富化源默认用于 `case close` 或
`enrich batch`，在 `analyze`/`auto`/`analyze-web` 中可通过 `--deep-enrich/--no-deep-enrich` 控制（未显式指定时，`analyze`/`auto` 在 `--mode authorized-active` 或配置显式深度富化 Key 时自动按两阶段辖区门控启用，`analyze-web` 在配置显式深度富化 Key 时自动启用）。DayDayMap 已内置并有逐来源回执。
ThreatBook、WhoisXML 等产品还要求核对账户权限并在 batch 中显式选择。

```bash
fxapk case source-catalog --category all
fxapk enrich inventory
fxapk enrich batch -t targets.txt -o enrich_out
```

目录和 inventory 不查询目标，也不证明账户可用；batch 默认 dry-run。核对目标、披露范围、
服务权限与预算后才加 `--no-dry-run`。画像选择、凭据槽和覆盖边界见 [USAGE.md](USAGE.md)。
配置不等于执行；逐来源区分 `hit/no_record/failed/skipped/disabled`，失败不代表无记录。

## 可选依赖与设备工具

| 用途 | 配置依据 |
| --- | --- |
| 支持的 PCAP 深度解密 | `python -m pip install "fxapk[pcap]"`；`dynamic` extra 同样声明 cryptography，不安装设备工具 |
| 离线定点复核与 AArch64 模拟 | `python -m pip install "fxapk[review]"`，包含 pyelftools、Capstone 5、cryptography、Unicorn 2；不安装 fxfetch/JADX/adb/Frida |
| 实验串案排序器 | `python -m pip install "fxapk[ml]"`；仍须通过独立标签与训练门 |
| jadx、adb、tshark、Frida、frida-dexdump | [工具链安装与路径配置](tools/TOOLCHAIN.md)、[固定 Python 工具版本](tools/toolchain-requirements.txt) |
| Android UI 插件 | 独立 `fxapk-android-ui`（核心 2.0.0+）；外部 Android CLI、adb 与授权设备；见 [完整指南](ANDROID-UI.md) |
| mitmproxy | 按工具链文档安装在独立环境，并显式映射可执行文件 |
| JADX 结构解析可选依赖 | 在本分支/源码检出目录下执行 `python -m pip install ".[jadx]"` 安装 `tree-sitter` 与 `tree-sitter-java`；默认仍为正则，仅 API `structure_backend="tree_sitter"` 可选并带回退（无公开 CLI 参数） |
| Hermes 字节码静态检查 | [fxapk-hermes](plugins/fxapk-hermes/README.md)：显式 `fxapk hermes inspect local.hbc`（3 键 host-only 契约）及 `analyze --hermes auto|off|required`（默认 `auto`，已装插件且在 Android APK、Split（`.xapk`/`.apks`）或 iOS `.ipa` 检测到 HBC 字节码时自动离线静态提取），支持 HBC v84–v99，纯本机静态、`python -I` 有界执行；`derived-hermes` 静态候选（`runtime_observed=false`）与直接证据隔离；不发布 PyPI（无普通 PyPI 安装命令），可从已发布的 GitHub Release 获取 wheel，或从源码安装 |
| Flutter AOT / REA / eBPF 可选插件 | [fxapk-flutter](plugins/fxapk-flutter/README.md)（Android ARM64 离线 Blutter 容器分析，以及 Android ARM64 `libapp.so`、配对 iOS `.ipa` `Frameworks/App.framework/App` 与 Windows 桌面便携 `.zip` `<root>/data/app.so` + `<root>/flutter_windows.dll` 的免 Docker 静态候选回退）、[fxapk-rea](plugins/fxapk-rea/README.md) 与 [fxapk-ebpf](plugins/fxapk-ebpf/README.md)（安装后默认按命令懒加载启用，可用 `--disable-rea` / `--disable-ebpf` 或 `FXAPK_DISABLE_REA=1` / `FXAPK_DISABLE_EBPF=1` 关闭；`ebpf capabilities` 与 `locate-offsets` 纯离线，`ebpf collect` 须授权 Root 真机）；均不发布 PyPI，可从 GitHub Release 附件或源码安装 |
| 本机只读语料库 MCP 服务 | [fxapk-mcp](plugins/fxapk-mcp/README.md)：本机只读 stdio 服务，启动需 `--corpus-root`，无网络、无写入，零写入核验复用既有已完成 checkpoint 的派生 SQLite 索引（`mode=ro&immutable=1`）并透明回退权威 JSONL；暴露 8 个只读脱敏工具（`corpus_match`、`evidence_slice`、`blocked_claims`、`five_layer_attribution`、`provider_roles`、`evidenced_actionability`、`subpoena_receipts`、`decode_provenance`），严格白名单投影、不回显敏感原值/密钥/保管编号/路径且对报告级回执保持 fail-closed，建议搭配同源匹配核心（旧核心缺少对应 API 时相关新工具返回 `unavailable`）。不发布 PyPI，源码安装见其 README |

默认 `capture`/`auto` 仍要求 Frida；显式 `capture --mode floor-only` 不用 Frida，
但需要 adb、设备 root 和设备侧 tcpdump。缺少前置条件可能阻断该步骤，不能保证所有命令自动降级。
先用 `fxapk selfcheck` 查看总体能力，再在设备检查已授权时用 `fxapk doctor --no-fix`。
selfcheck 不逐个验证 API Key 或账户权益；doctor 默认修设备，不能把它当成只读自检。

恢复链不依赖 REA 启用开关。`proc_mem` 后端需 adb 与 root，`frida` 后端还需兼容的主机/设备 Frida；调用前须已有授权观察窗口。文件事件仅支持离线复核，Unicorn 仅支持 AArch64，支持 `PT_DYNAMIC` 共享库（RELA 重定位、`.bss` 零页与按符号声明的外部导入桩），不支持 TLS 段；缺依赖记录 `unsupported`，不会自动安装或据零命中判断不存在。见 [恢复链](RECOVERY-PIPELINE.md)。

## 导出与外部集成

PDF 由本机浏览器渲染。普通 analyze 的 PDF 失败会提示跳过，只有 `--fmt` 中选中的其他格式
才会另行写出；`origin-check` 的投影失败有独立非零退出与状态回执。必须核对实际产物。
HTML/PDF、JSON、CSV 和文书可能含原值，不能当作已脱敏发布版；digest 也只做有限脱敏。

自定义 MCP、XLSX、消息/工单桥接不是运行核心 CLI 的前置条件。外部集成须保留报告/附件哈希、
来源、作用域和复核状态，不能用外部“成功”替代证据门。旧版集成流程的兼容边界见
[报告前材料工作流](PRE-REPORT-WORKFLOW.md)。
