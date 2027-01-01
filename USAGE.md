# fxapk 命令与数据约定

[返回项目首页](README.md) · [English](USAGE.en.md)

完整参数 `fxapk --help`；`fxapk` 未装成命令时用 `python -m fxapk.cli`。

## 命令表

核心公开顶层命令及命令组在此列出；完整子命令和参数以各项 `--help` 为准。可选插件条目需另行安装，隐藏兼容入口不要求列出。

| 想干什么 | 命令 |
|---|---|
| 分析一个样本（APK / IPA / EXE / MSI / ZIP；**默认联网**查归属） | `fxapk analyze app.apk --out out`（支持 Android APK/XAPK/APKS、iOS `.ipa`/`.app`/Mach-O/描述文件、Windows `.exe`/`.dll`/`.msi`/便携 `.zip`/目录；非 Android 样本零 `adb` 探测，不支持 `--dynamic`/`--extra-dex`）；不联网加 `--offline`；深度富化可用 `--deep-enrich/--no-deep-enrich`（缺省在 `--mode authorized-active` 或配置显式深度富化 Key 时自动按两阶段辖区门控开启）；常规被动静态分析含 JSON 输出时，含默认在线与 `--offline` 且不新增联网，默认以独占不覆盖方式同目录产出 `digest.json`、`provider-plan.json` 与合格 `letters/` 草稿，仅落盘绝不发送；加 `--no-companion` 关闭默认伴生产物并恢复传统单报告覆盖语义；`--with-offline-artifacts` 仍可用且与 `--no-companion` 互斥 |
| 授权联网留存 HTTP 跳转与响应（不执行 JS；可加 `--follow-cross-host` 允许跨主机跳转且逐跳 SSRF 校验） | `fxapk capture-web https://example.invalid/start --authorized --out private/capture.har` |
| 分析存下来的 HTML/JS/HAR（**默认被动归属富化**，不抓样本 URL） | `fxapk analyze-web <目录> --out out`；支持 `--enrich all\|attribution-only\|offline` 与 `--deep-enrich/--no-deep-enrich`，不联网加 `--offline` |
| 接入已保存的 fxfetch 任务包（离线） | `fxapk intake-fetch <ZIP> --fxfetch <可信本机CLI> --out <新目录>`；可加 `--review-manifest <清单>` |
| 离线核查 APK / IPA 上传地址配置 | `fxapk upload-config sample.ipa --peer other.ipa --output review.json` 或 `fxapk analyze sample.apk --offline --upload-config`。参见[配置核查](UPLOAD-CONFIG.md) |
| 复核已提供的定点证据 | `fxapk evidence-review <清单> --report <已有报告.json> --out <新目录>`；`--report` 可省略 |
| 已授权的定点 DEX/JNI 恢复 | `fxapk recover-runtime [<计划.json> \| --package <包名>] --out <新目录>`；支持包名自动寻 PID、`pm path` 拉包与 maps 自动筛选，兼容显式 JSON 计划 |
| 批量 | `fxapk batch <目录>` |
| 一把梭（接了 root 机才跑动态；**会改设备**） | `fxapk auto app.apk --out out`（默认开启 `--auto-bypass` / `--android-ui`、`--antidetect off\|java\|native\|both`、`--tls-backend auto\|frida\|ecapture`，支持 `--deep-enrich/--no-deep-enrich`；加 `--strict-unmodified-closure` 严格限制 modified-runtime 结案；验收门加 `--strict-case`，退出码 0/5/6 = complete/partial/failed） |
| 已有报告补多源查询与五层归属 | `fxapk case close out/app.json [--incident-at <时点>] [--strict-unmodified-closure]` |
| 离线导入调证回执并独占原子生成新报告（Linux/Windows；哈希封签核验，链完整且门禁全过时晋升闭环） | `fxapk case ingest-return out/app.json return-manifest.json --out out/app-return.json` |
| 显式授权的有界主动核验（默认只出计划；支持 `tls`/`tls-random-sni` 服务端指纹与拒连形态、`quic` 单包 Initial 探测等检查项） | `fxapk probe-target out/app.json --target <IP或域名> --business-host <域名> --allow <IP或域名>`；执行需加 `--execute --mode authorized-active`，最多 6 次请求，归档未脱敏 |
| 寻址链离线评估（只读） | `fxapk addressing-evaluate <清单.json> --out <结果.json>` |
| 固化 Phase-1 证据包 | `fxapk case package out/app.json --case-id CASE-001 --producer analyst --out out/case-package.json` |
| 校验包并与工作树外 corpus 对账（默认 dry-run） | `fxapk corpus reconcile out/case-package.json --corpus <库> [--apply]` |
| Phase-2 复核记录 | `fxapk case review out/case-package.json --reviewer reviewer --status accepted --gate-receipt phase2/gate-receipt.json --out out/case-review.json` |
| 并列查看四种状态 | `fxapk case status out/case-package.json --review out/case-review.json` |
| 一页要点（**默认脱敏**；仅接受顶层 JSON 对象报告，非对象输出前退出码 1） | `fxapk digest out/app.json`；看原值加 `--no-redact` |
| 离线复核线索与受文依据 | `fxapk report-review out/app.json --compare old/app.json --out review.html`。省略 `--compare` 即仅看本次。可加 `--format json --package-id 包编号` 输出候选定位。两种格式均含原值，指定新文件。|
| Android UI 截图、布局与固定动作（可选插件） | `fxapk ui --help`，见 [ANDROID-UI.md](ANDROID-UI.md) |
| 真机抓包 | `fxapk capture <包名>`（支持 `--mode`、`--antidetect`、`--tls-backend auto\|frida\|ecapture`） |
| 设备基础信息 | `fxapk doctor --profile device-only` 仅读设备信息，即使加 `--fix` 也不修复；本机 adb 服务可能启停。通过不代表采集条件满足。 |
| 设备体检 | `fxapk doctor --no-fix` 只检查；`fxapk doctor` **会动手修**（装 frida-server / CA） |
| 环境自检（`--offline` / `--no-probe` 跳过出网与 adb 设备探测，仅查本机路径与静态元数据；已安装 `rea`/`ebpf` 默认启用，可用 `--disable-rea`/`--disable-ebpf` 或 `FXAPK_DISABLE_REA=1`/`FXAPK_DISABLE_EBPF=1` 显式关闭） | `fxapk selfcheck --offline`（默认 `--online --probe`） |
| 批量查目标清单（默认 `--dry-run` 只估配额；可 `--resume`） | `fxapk enrich batch -t targets.txt -o enrich_out` |
| 报告入库 / 跨版本回归 / 反查 / 共享构建环境 | `fxapk corpus add out/app.json` / `regress` / `seen <值>`（可加 `--by sign_sha256\|so_sha256` 等字段） / `shared-build-env`（均需 `--corpus <库>`） |
| 串案候选（原值输出；分数不是概率） | `fxapk corpus link-candidates --corpus <库> [--model <模型.json>]` |
| 标签校验 / 离线评测 / 重复锚发现（聚合输出；discover 默认不出原值） | `fxapk corpus link-labels-validate --labels <jsonl>` / `link-evaluate` / `link-discover` |
| 解释候选 / 匿名关系图 | `fxapk corpus link-explain <SHA> <SHA>` / `link-groups`（默认 `--evidence-values omit`） |
| 训练门槛 / 训练实验排序器（模型只写工作树外；均需 `--labels` 与 `--corpus`） | `fxapk corpus link-readiness --labels <jsonl>` / `link-train --labels <jsonl> --model-out <模型.json>` |
| 导出 CSV / 比差异 / JSONL | `fxapk export out/app.json` / `fxapk diff a.json b.json` / `fxapk jsonl out/app.json` |
| JADX 使用位置、调用路径、家族对照 | `fxapk jadx usage <值> --jadx-cache-root <cache> --apk-sha256 <sha>` / `jadx callpath` / `jadx compare <a.json> <b.json> --jadx-cache-root <cache>` |
| DEX 字符串引用查询与导入（可选 fxapk-asc 隔离 worker） | `fxapk dex query` / `fxapk dex import`，见 [plugins/fxapk-asc/README.md](plugins/fxapk-asc/README.md) |
| Flutter AOT 静态分析（可选插件，离线容器） | `fxapk flutter capabilities` / `analyze` / `query` / `attach`，见 [plugins/fxapk-flutter/README.md](plugins/fxapk-flutter/README.md) |
| Flutter 字符串计数（Windows 本地固定磁盘，[安装](#flutter-与-hermes-安装)） | `fxapk flutter unicode-coverage libapp.so`，无需容器 |
| Hermes 静态检查（[安装](#flutter-与-hermes-安装)） | `fxapk hermes inspect local.hbc` 或 `fxapk analyze sample.apk --hermes auto --out rn-out` |
| 识别线（只读/离线；晋级门未过退出码 4） | `fxapk recognize reanalysis` / `labels validate` / `split build\|validate` / `evaluate` / `sideload` / `seal-signer-baseline` |
| 调证/协查文书草稿（原值输出，需人工复核；仅接受顶层 JSON 对象报告，非对象输出前退出码 1） | `fxapk letters out/app.json --out out` |
| 静态报告生成抓包计划；不执行抓包 | `fxapk capture-plan --help` |
| 线索查看、人工恢复与重放 | `fxapk lead --help` |
| 无损证据归档与离线校验 | `fxapk evidence --help` |
| 检查改动中的敏感字面值 | `fxapk leak-scan --help` |
| 资源与候选地址多信号源站核验；默认只出计划，显式授权执行 | `fxapk origin-check --help` |
| 从已有探针日志生成台账（原值输出） | `fxapk probe-leads --help` |
| 从已有 PCAP 提取台账（原值输出） | `fxapk pcap-leads --help` |
| 离线枚举日期派生的配置通道候选 | `fxapk config-channel --prefix … --domain …`（其余参数见 `--help`） |
| 配置对象取回；执行需显式授权参数 | `fxapk config-probe --help` |
| 配置声明端口与实测端口的归一化比对 | `fxapk port-normalize --declared <json> --report <report.json>`（其余参数见 `--help`） |
| 并入已验证网页观察，派生新报告 | `fxapk supplement-web --help` |
| 兼容入口；优先使用 `fxapk case phase2` | `fxapk phase2 --help` |
| 真机脱壳；仅已授权设备，查看参数不执行 | `fxapk unpack --help` |
| 重打包/装回设备；仅已授权设备，查看参数不执行 | `fxapk repackage --help` |

## 离线候选复核

| 找什么 | 看哪里 |
| --- | --- |
| 归档与 APK 交接 | 报告中的交接关联；网页观察不是设备运行证据。 |
| 同一目标的流窗口 | PCAP 台账的`flow_window_review`；覆盖不足不是无活动。 |
| 静态 APK 候选 | 下方只读查询；相似度不替代原件 SHA-256。 |
| 同级线索谁先看 | `digest` 的复核顺序；不补齐覆盖缺口或改变归属。 |

    fxapk corpus cross-view-candidates runtime-report.json --corpus evidence-corpus --limit 10

使用已脱敏的运行报告。默认不读保存的静态报告；显式指定`--stored-reports`才读取经哈希绑定的本地报告。MCP 只查已保存报告的脱敏摘要，不运行 PCAP 或语料匹配。离线合成基准可运行 `python -m tools.bench_corpus_recall`（仅在临时目录生成合成夹具并向标准输出打印 JSON，不读取外部语料，不代表真实世界召回率）。

## 阅读文件覆盖缺口

在 JSON 报告的 `meta.file_read_visibility` 中，`reason: decompression_budget` 表示累计解压预算已用完，该文件未读取。这不是文件损坏，也不是“未发现”；以 `visibility` 中对应来源的状态为准。部分隔离读取失败还会带一项可选的 `diagnostic`，旧报告没有该项也正常。`digest` 和 HTML 只为已判为部分可见的来源显示预算跳过文件数，不显示路径。计数只含开始读取前因累计预算耗尽而跳过的文件；读取过程中才触及解压上限（`actual_decompression_limit`）的文件不计入。若报告因裁剪而沿用某来源的历史快照，则保留历史说明，不用剩余明细重算这个计数。只读取已保存报告时也保留已有计数；只有重新评估该来源时才按当前明细更新。

有界离线 UniApp/DCloud 分析器只读取 `assets/apps/__UNI__*/www/` 下的 `manifest.json`、`app-service.js`、`__uniappservice.html`，受文件数、节点、单文件字节与总字节预算约束；在预算内遍历配置子树并保留完整 URL 路径与查询参数（仍拒绝含 userinfo `@`、畸形 URL 与不安全控制字符）；超预算、读取失败或加密内容记为显式覆盖缺口。针对编译态 `uni-app x`（UTS 编译至 Kotlin/DEX、无传统 `assets/apps/__UNI__*/www/` 目录），分析器在不额外打开 ZIP 成员的前提下仅从内存 DEX 字符串检测 `io.dcloud.uniapp` / `uts.sdk.` 标记，补充提取 `__UNI__` AppID（并产出 DCloud `CONFIG_KEY` 调证线索）、`uniCloud` 空间与端点、`uts.sdk.modules.*` 模块及业务 URL。远程配置分析器（`remote_config`）离线扫描 DEX、APK 文本资源、有界 native `.so` 以及 `WebContext` 文件与 HAR 正文，识别死信箱（MITRE T1481.001：GitHub raw/Gist、Gitee raw、Telegraph、Pastebin raw 与 OSS/COS/OBS/七牛/又拍/S3/R2 显式对象路径）及自定义 DoH（`/dns-query`）与 DNS-TXT 配置引导（`DEAD-DROP-DOH-TXT-BOOTSTRAP`）；境内可控平台直出 `建议调证` 与企业受文主体供 `fxapk letters` 套打，授权档（`--online --mode authorized-active`）抓取并经 HTML 正文剥离与多层解码回灌 `Endpoint(source="remote-config")`，当回包为加密信封时优先结合运行时活体密钥或静态 `crypto_recipe` 解密后再提取二级端点；Unity IL2CPP 的 `global-metadata.dat` 字面量表亦在 8 MiB / 10 万条内解码，将单个合法网络 URL 字面量回灌为端点并计数于 `meta.unity_il2cpp_literals`。离线厂商调证受理目录 `fxapk/rules/provider_subpoena_catalog.yaml` 将受理参考分为「已核验官方」（含核验日期、不含链接）与「未核实线索」两类，文书附录对基础设施及云厂商凭据线索附对应受理参考与取证清单，未观测时不作认定。来源可见性采用声明式规则与单调最坏缺口归约，无任何信号记为 `unknown`（未评估），后续观察不抹掉前置缺口。

## 比较两份报告

`fxapk diff old.json new.json` 只比较两份已保存报告，不重新分析 APK。线索、端点和发现各有一个 `comparison`。先看它的 `status`，再看 `added`、`removed` 或 `changed`：

- `compared_report_values`：两边都记录了格式有效的列表。显式的 `[]` 表示“报告记录为空”，不证明被分析对象里没有。
- `not_compared`：至少一边缺字段或格式不对。旧脚本仍能读取原来的差异列表和计数，但要先检查状态；此时零计数不等于“没有变化”。`old` 和 `new` 会分别标出情况。

`diff` 同时核对报告的 `package_name` 和 `meta.package_name`。旧报告缺少其中一处时，可使用另一处的有效包名；两处都记录时，必须都有效且完全一致。省略 `meta` 时，视为缺少 `meta.package_name`。如果报告含有 `meta`，它必须是 JSON 对象；`null` 或其他非对象值都会使包名身份无效，即使顶层包名有效。显式 null、空白、`unknown` 等占位值或畸形包名视为无效，不视为缺失。

两份报告各自明确的包名不同、同一报告内两处包名冲突，或至少有一个有效包名但另有无效记录时，命令会在标准错误流提醒：这是报告内容对比，不是同一应用的版本变化。提示不带包名原值，也不改变默认标准输出 JSON。

线索按 `(category, value)` 配对。普通模式和 `--report-details` 都会输出 `leads.changed`。例如，同一域名从甲服务商改向乙服务商调证时，增删均为 0，`summary.leads_changed` 为 1。该行 `fields.where_to_request` 给出两侧的值和字段状态。主体、接收方与运营者应分别核实。

同一服务商可能为同一个 APK 提供多种业务。合并分析阶段时，同一对象、同一受文方的调取事项和来源会一起保留。不同受文方分别保留各自的事项和依据。运营者尚未核实，符合起草条件的服务商线索仍可生成草稿。核对同一对象的多封草稿时，请用复核编号回查对应来源。标有“实例待核”的草稿须逐条核对原件，不能仅凭对象编号认定两条是同一条。

- `old`、`new` 保存报告记录，`old_effective`、`new_effective` 分别按各自的证据范围、准入和上传回执重算。查看 `fields.effective_advice`、`evidence_admission` 和 `signals` 了解升降原因。对比不会改写报告。新增和移除的投影按下标对应 `added_effective` 和 `removed_effective`。
- 两侧按各自原件重算静态发现、方法引用、配置消费、实连、同连接双向业务、桥接注册与调用、主体核实和起草资格。原建议与有效建议都没变时，复核事实仍可能变化。`review_signals` 中的 `review_changed` 和 `review_weakened` 分别表示事实变化和依据减弱，每条匹配线索各计一次。角色分列在 `role`、`subject_role`、`recipient_role`。
- 在 `report-review --compare` 或本地 `diff` 的 `fields.review_bidirectional` 等字段核对两侧值、状态、原因和来源。双向变成单向时，仍可保留实连及有独立依据的草稿。`incomplete` 表示复核未完成，`withdrawn` 表示上传依据已撤回。遇到同一采集记录冲突、旧台账截断或同目标冲突观测未能入账时，历史记录不能单独证明这次连接。请回查两侧原件。
- 单份 HTML 及对照中无变化的“无需调证”条目仍折叠。对照中降到该档、受文方变化或仅旧版存在的条目可在复核卡查看。可按新旧受文方检索，选择“变化”筛选降档等记录。对照不会恢复出函资格。
- 复核卡按批生成，当前与仅旧版记录每批各至多 4,096 条。超限时优先保留可起草记录，同等条件下变化记录优先。使用相同原件运行 `fxapk report-review 当前.json --compare 旧版.json --batch 2 --out 第二批.html` 查看下一批，单份报告省略 `--compare 旧版.json`。页面内筛选、翻页和打印复核卡只覆盖本批，原报告表格保留原顺序。
- `--format json` 的 `coverage` 区分当前总数、可起草数和本批数量。`comparison.counts` 统计整份对照，`comparison.in_batch` 按本批记录统计，不可比项另按组核对。已撤回的记录不进入当前复核卡，按 `comparison.withdrawn.locations` 标出的从 0 开始的下标，在 `fxapk diff 旧版.json 当前.json --offline` 的 `leads` 内回查。以上文件和命令输出均含未脱敏原值。
- 同键多条时仅用双方唯一对应的观测坐标配对。其余冲突保留两侧记录，列入 `leads.incomparable`。`summary.leads_incomparable` 按组计数，`leads.accounting` 按原始行数核对每侧的已配对、单侧和不可比项。`context` 分别保留报告中可用的样本、版本、受限主张和观测窗口。
- `corpus regress --json` 的每个样本用 `lead_changes` 列出增删、升降档、接收方变化、证据资格丢失和不可比数，`items` 用编号及字段名定位变化。等量升降也进入默认列表。报告校验失败或版本出处冲突时该项为 `null`。未变化的样本用 `--all` 查看。查看原值时在本地对两份报告运行 `diff`，其输出未经脱敏。
- 复核事实变化也计入上述默认列表。`items[].facts` 仅含布尔值、方法引用等级或空值与相应状态，来源、受文方原值和采集标识留在本地报告。

加上 `--report-details` 才输出下面这些字段，默认保留既有顶层字段。

`manifest_declarations` 仅在两份报告的明确包名一致时比较已读到的数值 `min_sdk` 和 `target_sdk`。每项单独判断；任一侧缺少可靠数值，或该侧的 APK 校验失败、清单不可信，该字段标记 `not_observed`；即使报告留有数字也不参与比较，不会套默认值。相同包名也不证明两份 APK 来自同一签名者。

`analysis_notes` 列出两份报告各自记录的失败和跳过项，不包含原始错误说明。`not_recorded` 表示报告没记录分析项状态，`invalid` 表示状态记录不可用。这些提示不判断每组列表是否扫全，也不改变原有增删或计数。

`coverage_observations.java` 分别展示两份报告的 JADX 覆盖，而不是分析器是否运行成功。它只输出稳定原因码，例如产出不全（`producer_partial`）、文件数上限（`scan_limit_hit`）、单文件被截断（`source_file_truncated`）、Java 文件读取失败（`read_failed`）或清理未完成（`cleanup_incomplete`）。DEX 输入读取失败（`producer_dex_input_read_error`）和 Java 源码保存失败（`producer_java_save_error`）都须由同次受控运行回执佐证，均可出现在部分覆盖或超时报告中，不输出原始错误文本。这两个文件级原因码只会在部分覆盖且扫描计数与回执相符时出现。旧报告只有 JADX 成功、没有覆盖回执时是 `unknown`。这不会改变端点差异，也不能证明任何清单已查全。

## 隐私与输出

`digest` 默认有限脱敏：遮蔽高敏类别值（含云凭据 `provider:key=[REDACTED]`、高敏/受保护 `CONFIG_KEY` `key=[REDACTED]`、含 `?`/`#`/`@`/`;` 的 URL，矩阵参数一并遮蔽）；线索自由文本、findings 标题与 visibility/closure/overseas_targets/control_chains 投影中的 URL 及固定形态的邮箱、国内手机号、证件号和长数字串同样遮蔽（`id`、`status`、哈希等标识字段的取值只含字母数字与少量符号且不含 Telegram bot token 时原样保留，取值中含手机号（可带 86/+86 前缀）、证件号、16–19 位卡号形态数字段或 OTP 键值的除外；整串为合法哈希（可带 md5/sha1/sha256/sha384/sha512 前缀）时仍原样）；姓名、地址、境外号码等无固定形态内容不保证移除。`--no-redact` 恢复原值。

`digest` 和成功的 MCP `blocked_claims`、`five_layer_attribution` 响应按需附带 `offline_model_review`，仅供人工复核。

- RD6 仅显示保存的校准状态 `ok` 或 `unavailable`。RD8 显示 `available`、`no_prefixes`、`unavailable_dex_blind` 或 `unavailable_prefix_scan`。只有 `available` 计数已记录的前缀候选，上限为 32。`no_prefixes` 仅随其他复核信息展示。
- RD9 汇总前 2,000 个端点条目中的域名候选和豁免标记。RD11 仅汇总前 128 条证书记录中的复核提示。截断时，计数只涵盖已检查的条目。证书身份核对仍须回查 `sign_sha256`。
- RD10 归档响应分类器独立运行，结果没有对应的已保存报告字段。
- RD7 排序器仅在显式启用的合成评测中使用。

受保护跨平台（Android / iOS / Windows）云/SaaS 凭据（精确上下文键名）仅做离线提取、不联网验密，本地 `report.json` 与 `letters` 保留原始凭据并路由至对应云厂商企业受文主体；默认 `digest` 与只读 MCP 投影仍固定脱敏为 `provider:key=[REDACTED]` / `key=[REDACTED]`。

跨平台 WebRTC 屏幕共享与商业 RTC 调证分析（`rtc_screen_share`，覆盖 APK 与 `analyze-web` HTML/JS/HAR）同样遵循本地原值留存与默认脱敏分离：商业 RTC 配置键（`provider:key=value`，`CONFIG_KEY`）与硬编码 TURN 中继凭据（`webrtc_turn:<host>=<user>:<pass>`，`BACKEND_CREDENTIAL`）在本地 `report.json`、HTML、CSV、`letters` 与 `digest --no-redact` 中原样保留并路由至对应境内法律主体；默认 `digest` 将 TURN 凭据遮蔽为 `webrtc_turn:<host>=[REDACTED]`、将 ZEGO `app_sign` 遮蔽为 `zego:app_sign=[REDACTED]`，`meta.rtc_screen_share` 仅投影无密文计数摘要。

以下出口原样输出高敏值，须单独审核：`jsonl`、`diff`、`lead show/restore/replay`、`corpus events/ls/seen/shared-config/shared-native/shared-build-env/link-candidates`、`probe-leads`、`pcap-leads`、`export` CSV、HTML/PDF、文书、corpus 存证、`case_correlation.json` 与 `report.json`。`corpus link-discover/link-explain/link-groups` 默认 `--evidence-values omit`，显式 `--evidence-values raw` 恢复原值；`link-labels-validate/link-evaluate/link-readiness/link-train` 只输出聚合结果。归档还可能包含源目录路径；压缩不脱敏，也不授权向第三方传输。

## 证据归档

`fxapk evidence pack <目录> --out evidence.zip` 默认 ZIP64/Zstd 6；旧工具兼容用 `--compression deflate`。`evidence verify` 流式校验整包，`evidence extract --out <新目录>` 逐字节提取。原 manifest、SHA-256 与 package_id 保留；归档索引只证明内部一致性，不替代案件证据门。

`capture` / `recover-runtime` / `intake-fetch` / `evidence-review` 可用 `--archive-out <新ZIP>` 代替 `--out`，并可加 `--archive-compression deflate`。业务 partial/failed 不因归档成功变成 ok；只有本次暂存目录在归档发布并校验成功后自动清理，失败保留材料和回执。

归档内读取用 `archive.zip::relative/member`；`evidence-review <ZIP> --archive-member replay-plan.json` 重放已保留输入，`intake-fetch <ZIP> --archive-member saved-task.zip` 接入包内任务，`evidence analyze <ZIP> --member sample.apk --out <新目录>` 固定离线分析。单成员先核验再交给分析器；PCAP 与 socket/UID 命令及运行时读取 API 支持成员引用。`evidence case-verify` / `corpus-add` 是整包临时展开的例外，仍走原案件验包与 corpus 边界。兼容性、上限、隐私及文件系统元数据限制见 [EVIDENCE-ARCHIVE.md](EVIDENCE-ARCHIVE.md)。

## 已保存网页材料

网页材料可附 `--evidence-handoff <证据目录外的JSON>`：
`fxapk.web-evidence-handoff.v1` 逐文件校验原始大小/哈希，绑定采集来源、HAR entry 与覆盖缺口。
文本坐标按解码后 codepoint 计；HAR 正文坐标另带 entry 的 JSON pointer，不当原始字节偏移。
截断、TLS 忽略验证、关联未知、DOM 快照作为待核来源保留；哈希吻合不证明材料真实性或目标 App 归属。
采集范围与未分析附件见 `meta.web_capture_visibility`，完整交接回执见 `meta.web_evidence.handoff`。

侧载双平面离线联动：对已保存的离线网页报告与离线 APK 报告，可运行 `fxapk recognize sideload --web-report web.json --apk-report app.json --out sideload.json`（可选 `--apk`、`--handoff`、`--binding-mode declared-pair`、`--signer-baseline`、`--install-source-receipt`）；默认仅对 L1 哈希直绑或 L2 独占可注册同源签发 `primary`，`declared-pair` 人工配对最高进入 `review`，不产生 `primary`。`fxapk intake-fetch`（支持可选 `--sideload-signer-baseline`）也会在同一回执 `intake.json` 顶层自动产出 `sideload_assessment`，缺省材料时优雅降级为 `degraded`。离线正版签名基线可通过 `fxapk recognize seal-signer-baseline --input <APK或目录> --out baseline.json` 提取并作 SHA-256 规范封存（支持 V2/V3/V3.1 轮换血缘、Verity 树根及 `.apks`/`.xapk` 容器，零本机路径与文件名输出；默认硬拒 Android Debug、AOSP 公开测试密钥及无血缘多签名冲突，可选 `--merge-baseline` 增量合并、`--allow-partial` 部分封存退出 5、`--allow-test-signers` 仅限本地测试夹具演练）。

离线大文件解析：普通 PCAP ≥32 MiB、离线 WebContext HAR 合计 ≥16 MiB 时自动由受控子进程解析，无新增参数；校验失败不交出未核验的解析结果、不回退进程内解析，原因示例包括 `memory_limit_unavailable`（如 macOS）、`output_drain_unverified`、`cleanup_failed`（超时等其他资源失败另有原因码）。归档成员 PCAP 不在此列。

`intake-fetch` 调用独立的兼容 fxfetch CLI，校验已保存 ZIP 与副本哈希，将网页和原始包（APK / IPA / EXE / MSI / ZIP；其他类型记 `unsupported/package_kind_not_supported`）分路离线分析，不重访来源 URL；同包配置解码、侧载评估与跨阶段关联仍只用 APK。`--fxapk` 可指定可信本机分析入口；`--timeout` 默认 600 秒、范围 1–3600，用于子进程与定向复核的共享预算（清理与报告落盘可额外耗时）。默认绑定当前 Python 的入口，离线子进程关闭设备探测；仅源码运行且没有同解释器入口时须指定 `--fxapk`。`--review-manifest` 只匹配一个已分析的原始包；没有清单时复核阶段明确 `not_run`。原件、各阶段日志、`intake.json` 和 `index.html` 保存在新目录；ZIP 最大 2 GiB，最多分析 8 个、各不超过 512 MiB 的原始包（APK 优先占用名额，其他类型用剩余名额）。契约见 [OFFLINE-REVIEW.md](OFFLINE-REVIEW.md)。

`evidence-review` 接收绑定输入 SHA-256 的清单，支持 `native/trace/filesystem/crypto/dex/jni/emulate/recover/acquisition`；输出逐任务回执、`review.json`、`feedback.json`、report/digest/HTML。依赖未验证时后续依赖任务 `not_run`，独立任务继续。三个新入口的终态退出码为 `0/5/6 = ok/partial/failed`；入口参数或前置读取错误退出 2。复核状态不等于 `closure` 或 Phase-2 人工接受，详细回执与日志可能含原值。macOS 无法强制内存限额的阶段明确 `unsupported/platform_memory_limit_unavailable`，不启动子进程；没有可用结果的接入或恢复链为 failed。恢复链因来源未绑定，当前有产物时最多 partial，不会以退出 0 声称恢复全贯通。

## 采集与探针记录

**抓包提示「网络受限」时，先看提示出现在哪里。**

- **运行环境拒绝连接**：主机可能分别限制出站连接、本机回环和设备访问。fxapk 参数不能改变这些权限。
- **手机或 App 在开始抓包后无网**：先看设备自身连通性，再看日志中的代理启动、ADB 转发和代理恢复记录。没抓到流量不等于 App 没联网。
- **第三方归属查询失败**：这不等于抓包失败。`auto --offline` 只关闭第三方联网富化，不阻断设备上的 App 流量。`capture` 没有 `--offline` 参数。

**运行前注意：** `auto --no-fix` 只关闭体检修复，仍可能安装和运行 App。`capture --mode floor-only` 不新设代理，但可能清除与 fxapk 默认配置匹配的设备代理，即使该代理是手动设置的。只在已授权的测试设备上采集。

**看退出结果：** `capture` 的采集错误、跳过、降级分别为 1、2、3；归档失败单独报告。`auto --strict-case` 的 0、5、6 是闭环结果；写出失败可能返回 1，`auto` 报告已取消状态时返回 130。

**可选离线路由快照：** 将 FXAPK_BGP_SNAPSHOT 指向本地快照，或使用默认路径 ~/.fxapk/data/global_bgp_cloud.v1.bin。selfcheck --offline 显示未配置、就绪或校验失败；快照不随发行包提供。查询结果只补充复核线索，不确证源站或运营者。

**仅做本机静态检查、跳过出网与设备探测：** 用 `fxapk selfcheck --offline` 或 `fxapk selfcheck --no-probe`。二者均跳过全部外部网络连通性与 `adb` 设备探测（`online-enrichment` 与 `device` 均报 `disabled`），仍检查本机可执行文件路径以及可选 Python extras（`extra:jadx/review/pcap/ml`）与可选插件的静态元数据存在性（不校验版本约束，不导入或验证运行时）。

- `recover-runtime` 支持显式 JSON 计划或 `--package <包名>` 模式（自动解析/按需启动目标 PID、`pm path` 拉原 APK 且 `<=256 MiB`、自动按优先级筛选 `/proc/<pid>/maps` 并排除系统库与 `boot.art/oat/vdex`，记录 CompactDEX 账目）；通过 `getconf PAGESIZE` 探测设备页大小（兼容 4 KB 与 Android 15/16 16 KB 页，离线/异常回退 4 KB）并按实测页大小校验区间对齐与 `proc_mem` `dd` 块读取。`proc_mem` 读取选定页，不采 JNI，`frida` 观察 DEX/JNI。最多 32 段、合计 32 MiB、每段 8 MiB，要求页对齐并核对进程启动标识。取得的 DEX 原字节接入 `analyze --offline --extra-dex`、方法验证和真实 JADX 子进程。重分析从报告顶层读取 `analysis_status`，后续成功不抹掉此前失败；`unpack` 请求的重分析失败时返回 error 并保留已取得 DEX。详见 [RECOVERY-PIPELINE.md](RECOVERY-PIPELINE.md)。
- `no-proxy` 观察轮不请求 TLS 校验修改；MITM 轮与原版 `floor-only` 轮分别留档。
  OkHttp 不再次执行请求正文的 `writeTo()`，正文标为 `not_read_non_interference`；
  SQLCipher 只观察路径与密钥，不在应用连接上执行导出 SQL，标为
  `not_attempted_non_interference`。因此未读正文、未导出库不是阴性结果或导出失败。
- `capture` 与 `auto` 支持 `--tls-backend auto|frida|ecapture`：在 ARM64 Root 真机配置主机 `FXAPK_ECAPTURE_BIN`（优先推送并校验 SHA-256）或已部署 `/data/local/tmp/ecapture` 且通过 `FXAPK_ECAPTURE_SHA256` 钉定 64 位 SHA-256 身份时，可用内核级零 Frida 注入方式捕获 TLS 1.2/1.3 与 QUIC 流量（自动探测应用内嵌 `libflutter.so`/`libcronet.so` 并做严格路径校验，未展开 `.so` 时自动回退系统 SSL 库），收尾原子拉回 `ecapture.pcapng` 并提取 `pcapng` DSB（`TLSK`）密钥追加至 `out/tls.keys`，经 `tshark` 解密 HTTP/1.1、HTTP/2 与 HTTP/3（旧版 `tshark` 自动回退 `http/http2`）产出 `source="runtime-tls-decrypted"` 端点；`doctor` 中 eCapture 为可选信息项，不影响整体通过判定。
- 探针安装、触发、丢弃和截断分别记录；Java bridge 就绪不等于各 hook 安装成功。内置与独立 Frida 脚本同时兼容 Frida 16/17（保留 Frida 16 内置 `Java`、Frida 17 缺 bridge 时安全降级不死锁，`doctor` 同时核对主机 CLI 与 Python `frida` 跨 16/17 主版本失配并报告 `java_bridge` 状态）。
  缺少回执保持 unknown，未触发或未找到 API 不等于反检测，也不证明不存在相应行为。
- `probe-leads` 回灌保存原始日志字节哈希、解码文本哈希、行号及 codepoint 坐标；
  日志超过 8 MiB 或导入线索超过 10,000 条时拒绝导入，而不是静默截断后声称完整。
  内置探针事件并回以同一次读取的运行时报告字节哈希和实际数组 JSON pointer 定位，
  同值的不同 occurrence 保留。脚本/采集身份缺失不补造；哈希不证明真实性或目标 App 归属。
- HTTP `messages[].ts` 为 epoch 秒；Frida 事件的 `ts` 为毫秒，导入后的 `observed_at`
  统一为秒，`event_time_semantics` 保留生产者单位。未知通道或无效时间保持 unavailable。
  回调在脚本加载前绑定本次 spawn 的 PID 与脚本哈希；重试、加载中或迟到的事件保留原身份。
  未逐事件绑定时，PID/UID/脚本不能从最终采集摘要补齐，并记录 `process_binding_missing`。
  端点与事件共享有界读取及同一原始哈希；畸形或超限报告记 unavailable/partial，不当零发现。
- `meta.capture_safety_comparison` 对原版 PCAP 基线与探针轮作保守比较；`digest.capture_safety`
  只压缩该回执。只有同一原版 APK、前台确认、显式引导页/网络检查、匹配动作/初始状态/环境声明
  及仍可验证的检查材料都具备时才形成可比信号。状态可为 `inconclusive`、`reported_regression`、
  `baseline_failed` 或 `no_reported_regression`，均不证明因果或普遍无干扰。
  采集 done 不等于通过引导页；零流量不等于应用无网络。不会自动清数据或重置设备状态。

## 被动资源画像与批量富化

`enrich batch` 可显式选择 `--providers fofa_profile,fofa_host,daydaymap_profile`，先 dry-run 核对服务、披露范围与预算，再加 `--no-dry-run`。搜索只取有界首屏，记录已报告总量、实际返回量与覆盖状态；未知总量、缺字段和权限失败不等于"没有资产"。产品、证书和测绘时间帮助判断服务类型，不能单独确认云实例、租户或运营者。

`--retain-responses` 把原始响应正文写到输出目录的 `raw-responses/`（可能含敏感内容，未脱敏）。上限按每次“目标 × 富化器”调用计：单件 4 MiB、累计 32 MiB、256 件，超限条目只记 `bytes` 与 `sha256` 并标 `skipped`，该来源的留存记为不完整。一次 batch 最坏占用约为 目标数 × 富化器数 × 32 MiB。

结果按目标追加写 `enrich.ndjson`，`enrich.csv` 是重建投影。响应哈希是核对锚点，归一化字段在节点与字节预算内保留被动目标响应头、Cookie 与完整目标 URL（同时严格剥离本机 `.env` 富化 API 密钥与错误回执敏感头），不是完整原始响应存档。权限/额度错误及连续失败熔断后本轮其余目标标跳过。`--credential-slot 2` 支持 Quake、DayDayMap 及其画像，不自动换号。

配置 `https://fofoapi.com` 时，HTTP 200 中明确标注的“官方错误信息 [-403] 访问权限不足” <!-- leak-scan: allow public relay API hostname required for provider-specific protocol compatibility -->
记为 `failed/upstream_permission_denied`，不能据此判定本机中转 Key 无效。

服务恢复后可加 `--recover-transient`：按来源间隔调用（`--provider-interval` 默认 2 s），瞬时限流、超时或解析失败每个来源最多补试一次（`--retry-delay` 默认 15 s），Retry-After > 60 s 延后；鉴权、权限、额度错误不重试。原失败与补试分别留痕，恢复不抹除历史缺口。

Hunter 默认在搜索前读取账户免费余额并在本机账本（`~/.fxapk/hunter-quota.sqlite3`，可用 `FXAPK_HUNTER_QUOTA_DB` 指定）预留积分，同账户按 UTC+8 日期共享每日 500 积分上限；余额未知或预留失败即停。`FXAPK_HUNTER_CREDIT_MODE=free_only` 在请求前返回 `disabled / free_only_billing_unverified`。账户配置见 [.env.example](.env.example)。

- 多源富化保留查询时间、提供方原始时间字段与来源家族，不把现在的查询结果视作事件发生时的关系。
  Shodan 与 InternetDB 同属一个家族，不当两份独立佐证。调证候选分别列服务角色、所需端点/端口/
  时区时间窗/App 关联标识、要调取的账户/绑定/日志与待核问题；CDN 可先调绑定和回源配置，
  不冒充 Origin。法律渠道与历史关系仍需核实，ASN/RDAP/承载/CDN 不证明 App 运营者。
  `digest.closure.request_targets` 是有界摘要，正式判断回查完整 closure 和逐来源回执。
- 离线规则覆盖包含固定版本 PSL（`===BEGIN PRIVATE DOMAINS===` 私有后缀离线标注，单独适用 MPL-2.0）与 cdncheck 风格的离线校验覆盖（仅用于佐证本地维护的阿里云/腾讯云规范 CDN 事实，不包含生成的 IP/CIDR 列表），详见 [fxapk/rules/THIRD_PARTY_NOTICES.md](fxapk/rules/THIRD_PARTY_NOTICES.md)。本地 CDN 边缘或租户提示仅作归属线索，不等于源站（Origin）。
- 被动路由富化器 `bgp_topology` 仅对 IP 端点查询 RIPEstat 与 PeeringDB（每端点最多 14 次请求，`--offline` 下不运行），只在 `case close` 与 `enrich batch` 运行（普通 `analyze` 记 `deferred_case_close`），且须为两个 origin 显式配置 `FXAPK_HTTP_RATE_LIMITS` 才启用；结果投影为独立的 `network_topology` 层，不进五层归属或闭环门控（读法见下方[阶段间证据契约与四种状态](#阶段间证据契约与四种状态)）。
- `case close --incident-at <epoch 秒|YYYY-MM-DD|ISO 时间>`：域名的被动 DNS 历史解析 IP 写进独立槽位 `meta.closure.targets[].historical_resolution_targets`，不进 `dns.ips`、`resolved_ip_enrichment`、`resolved_ips`。逐源逐条判时间窗，只有 `first_seen ≤ 案发时点 ≤ last_seen` 且区间不早于 RDAP 注册时间时才计当前案件证据（`scope=case_evidence`），只有 `last_seen` 的记录（如 VT）恒为批次参考；注册前的前任记录与已知拦截节点剔除。历史目标的闭环状态恒为 `partial`，不写第 5 层运营主体。同一步还给出 `registration_age`（RDAP 注册时间到签名证书 `not_before` 的整数秒差，30 天内记 `short_lived_nrd`）、`ct_related`（crt.sh 同证书、报告里尚未出现的主机名）、`meta.closure.reverse_proxy_clusters`（被动 JA4S+JA4X 成对相同的 ≥2 个非具名边缘 IP，只作复核、不写边缘归因）与 `meta.closure.origin_check_plan`（需 Origin 而未确认的目标的候选源站 IP：非当前解析的非边缘历史解析 IP、同 TLS 叶子公钥或同 HTTP 标题的非边缘 IP；纯离线、不执行，给出 `origin-check` 命令；`--mode authorized-active` 下逐个列出 8443/8080/2083/2087/8888 端口与 `/favicon.ico` 响应体比对命令。签名证书 `not_before` 是证书有效期起点而非签名时刻，APK 不带可核验的签名时间）。
- `letters` 生成的本地 `letters/*.md` 末尾附「观测时间窗与时钟校准」小节：线索证据 `observed_at` 的最早与最晚时刻（UTC+8，整数秒；没有则写「未记录观测时间」）与采集设备时钟偏移（`meta.device_clock_skew_ms`，设备时钟减宿主机时钟的整数毫秒，由 `capture` 在写运行时报告前用 `adb shell date +%s%3N` 取往返中点测得；设备不支持毫秒或取数失败时写「未测量」）。该小节不进 `digest`，不参与闭环。厂商受理目录新增推送（`push_saas`：极光、个推、友盟推送）与实时音视频（`rtc_saas`：声网 Agora、即构 ZEGO）通用取证清单，均为未核验受理渠道。
- 函件单列已核验的同连接双向业务窗口，按轮次和运行版本展示 UTC+8 起止时刻。仅使用本条线索通过复核且来源相符的连接。没有引用观测时间时仍标明缺失，不用业务窗口、报告生成时间或设备偏移补算。每条最多展示 128 个不同窗口，其余可按复核编号回查 `report-review` JSON 的 `observations`。
- 服务商分层核查路由：`case close` 写 `meta.closure.provider_routing`，逐目标按 ①注册商 → ②权威 DNS → ③CDN/边缘与 Serverless 网关 → ④对象存储 / 支付 / OV-EV 证书 → ⑤上游承载列出服务商与检索键（`lookup_keys`），`report_level` 另列远程配置对象所在的对象存储桶（含路径式 `<区域端点>/<桶>/`）、支付商户号（`mch_id=` / `sub_mch_id=` / `alipay_pid=`）与 Apple TeamID。第 ⑤ 层只取非边缘 IP 的 `request_target` / `hosting_delivery`。只是检索指引，不改闭环状态、不推断运营者。腾讯云 API 网关 `service-<ID>-<APPID>.<区域>.apigw.tencentcs.com`、阿里云函数计算 `*.<区域>.fcapp.run`、Cloudflare Workers/Pages、Vercel 的租户默认域与 CloudFront 一样按服务商检索键处理；对象存储新增火山引擎 TOS 虚拟主机式桶，远程配置发现新增百度 BOS、天翼云 ZOS、火山 TOS、金山 KS3。闭环 Top-N 选标在同等运行时证据下，优先有代码消费者绑定（`config_consumer_bindings`）的远程配置后端。
- Windows 与 iOS 静态补齐：MSI 内嵌 CAB 也按主程序导入表检查同装伴生 DLL（`WIN-DLL-SIDELOADING-PAIR`；部署目录未经 Directory 表核实，候选标 `same_directory=unverified`，结论封顶 MEDIUM）；目录、ZIP、MSI 三种输入都把前 2 个未签名或签名方与主程序不同的伴生 DLL 的字符串并入取证语料（`sideload_strings_extracted`）。主程序附加数据识别 NSIS / Inno Setup / 7z 自解压载荷（不展开，记覆盖缺口 `pe_installer_overlay_unextracted`、可见性 partial）。MSI CustomAction、`.lnk` 参数与样本内 `.ps1/.bat/.cmd/.vbs/.js` 里的注册表 Run 键、计划任务、启动文件夹、服务创建产 `WIN-SCRIPT-PERSISTENCE`，PowerShell `-EncodedCommand`（含任意前缀缩写）解码后的 URL 进端点。云/SaaS 凭据识别从 Android 扩到 iOS 与 Windows 样本（网页观测仍不扫）；文本资源新增 `.yaml/.yml/.toml/.env` 与 `asar/` 解包成员。iOS `CFBundleURLSchemes` 注册支付类 App 自身 Scheme（如 `alipays`、`weixin`）产 `IOS-PAYMENT-SCHEME-HIJACK`；带应用号的 SDK 回调 Scheme 不算。
- iOS 无扩展名文本：`.app` 内（主程序、`.framework/`、`.appex/`、`_CodeSignature/` 除外）与 Electron ASAR 内无扩展名成员按内容准入（不以 Mach-O/ELF/PE/ZIP/bplist/Hermes 魔数开头、前 4 KiB 无 NUL），进入端点、云凭据、加密与接口面扫描；ASAR 内无扩展名二进制直接跳过，不计 `asar_binary_text_skipped`。
- 被动 JA4 仅从已完整录制的 ClientHello 计算，被动 JA4S 仅从完整 TCP/QUIC ServerHello 计算（排除 TLS 1.3 HelloRetryRequest），被动 JA4X 仅从 TLS <= 1.2 明文叶证书 DER 计算（绝不在 TLS 1.3 密文记录或 QUIC 上伪造）；三者在语料库中均仅构成弱描述性共享线索，不能据此认定为同一运营者或同一主体。

## JADX 索引

HTML 报告的「看到了多少」和 `digest` 的 `visibility.java_scan` 会显示 JADX 已读取和已枚举的 Java 文件数。例如 2/3 只描述本次枚举出的 Java 文件，不是整个 APK 的覆盖率。即使显示 N/N，单个 Java 文件的内容也可能因字节上限而截断。结合 Java 可见性状态和缺口说明阅读；旧报告没有可靠计数时不显示比例。若执行回执明确记录 JADX 漏载输入，即使已枚举的 Java 文件全都读完，报告也不会标为完整覆盖。

在 `digest.jadx_index.comparison` 中，缺失或无效的分项计数为 `null`（不是零）；仅当四项都有已记录的非负整数时才计算 `total_regions`。

多索引查询默认读 cache 根的 `fxapk-jadx-index-map.json`（或 `--index-map`）。旧 1.6 索引只为建库时选定值保存 postings，`coverage=complete` 不保证新值已覆盖，查询另报 `query_coverage`。启用 `--jadx-cache-root` 的新分析会在 `query-sources` 保存有界 Java 快照供后续新值查询。快照与 `--out` 回执含受控材料，不公开提交。`callpath` 的 `name_unique` 只是简单名唯一，不证明方法绑定。`jadx compare` 的相似性不代表同一运营者。

若怀疑旧版曾漏存 Java 源码，请保留旧缓存和报告以供复核。用新版重新分析同一 APK：`fxapk analyze <APK> --offline --jadx-cache-root <新空缓存目录> --out <新报告目录>`。若原分析使用了 `--extra-dex`，重跑也要加上 `--extra-dex <原额外DEX列表>`，并按原顺序传入同一批 DEX 文件。

切换查询目录前，核对新报告的 `meta.jadx_receipt.complete` 为 `true`，并用 `meta.jadx_index_key` 找到新缓存内的 `<index_key>/manifest.json`。核对其中的 `dex_lineage` 与原始输入记录一致，包括 APK 内 DEX 和额外 DEX 的 SHA-256 及顺序。如果无法核对原输入或重跑缺少其中一份，只能说明本次运行的覆盖，不能认定已恢复原证据范围。更新程序不会自动修复或作废旧索引。

Java 主扫描、持久索引和查询源快照的覆盖各自独立：分别看报告的 `meta.jadx_receipt.complete`、索引 manifest 的 `coverage`、报告的 `meta.jadx_query_sources.coverage`。只有原输入一致，且相应覆盖明确为完整，才把新目录用于对应范围的完整查询。使用 `jadx usage` 时还要核对本次回执的 `coverage` 和 `query_coverage`，两者分别反映持久索引和源快照查询，不能互相替代。主扫描为 `false`、相关覆盖为 `partial` 或所需字段缺失时，只使用已找到的结果，不认定已恢复原范围。即使覆盖完整，空结果也只表示本次实际观察的内容中未找到匹配项，不证明它不存在。

在本分支/源码检出目录下，可选安装 `python -m pip install ".[jadx]"` 以引入 `tree-sitter` 与 `tree-sitter-java`。默认结构解析仍为正则；仅 Python API 支持 `structure_backend="tree_sitter"`，遇不支持或解析受限时自动回退到有界正则，不提供公开 CLI 参数。

## 线索评测与版本对照

`fxapk recognize evaluate --task clue` 保留原有输入、指标与门禁。v1 的有效率统计前 N 条已标注项中真值有效的比例，联合命中包含双方归属均未知的情况。新增 `clue-v2` 将已确认归属命中、错误、弃判和正确保留未知分开。所有命令只读本地材料，输出须为新文件。

```bash
fxapk recognize clue-export --report report.json --out predictions.json
fxapk recognize evaluate --task clue-v2 --manifest split.json --labels labels.jsonl --split test_temporal_seen --params params.json --predictions predictions.json --report report.json --evidence evidence.json --gates gates.json --out score.json
```

参数示例为 `{"top_n":10,"layers":["gold_external","adversarial"]}`。阈值示例为 `{"strict_joint":{"min":0.5},"ownership_error":{"max":0.1}}`。阈值由评测方事先确定。输入错误退出 2，请求门禁但不适格或未通过退出 4，成功退出 0。无分母的比率输出 null，并列入 `undefined`。

导出按 digest 的有效证据投影和优先级顺序进行，取完整列表，保留原件中从 0 起算的位置、引用摘要和版本。只对准入来源读取显式 `predicted_verdict` 和 `predicted_ownership`。前者缺失时以准入线索作为有效性正预测，后者缺失时保持 unknown。建议、归属、主体与受文方分别计分。未自动将无需调证解释为无效。未准入时有效性与归属都弃判。重复身份需人工消歧。

报告读入再写回时，按原线索保留已提供的 `role`、`subject_role`、`recipient_role`、`predicted_verdict` 和 `predicted_ownership`。没有这些标注的旧报告保持原有字段集合。类别或线索值改变时，原标注记为 `unknown`。只更换主体或受文方时，仅对应的角色记为 `unknown`。预测本身不授予出函资格，也不能证明服务商运营了应用。

外部评测导出的报告摘要、证据引用、排名和绑定信息不作为线索标注写回。报告内容改变后，须用当前原件重新运行 `clue-export`。旧版完整导出与新原件不匹配时拒绝重放，未核实的手工预测不计作已有证据。

同一对象的多条记录有各自独有的来源时，`clue-export` 逐条导出，保留 `bindings[].object_ref` 和来源摘要 `anchors`。缺少可区分来源时仍报 `ambiguous_clue_ref`。如果独立标签只标了对象，`clue-pair` 会在相应侧列出 `unbound_object_labels`，工程验收进入复核。计数按样本和运行模式分别统计，同一对象在两侧只计一次。

原人工 `{"candidates":[...]}` 可直接用于 v2 观察。只有对原报告逐项回查、独立证据已核验、切分与标签摘要相符且符合外部评测条件的结果可通过门禁。引用验证只证明能定位报告中准入的来源，不能证明线索真实。详见 [标签、封存与配对说明](DEVELOPMENT.md#线索评测协议)。

## 语料库

所有 `corpus` 子命令须 `--corpus <库>` 或 `FXAPK_CORPUS` 指向 **git 工作树外** 的库目录。

- 报告内容可重建到 `manifest.jsonl`；人工确认的多案关联、隔离状态和入库顺序只写在非派生 `catalog.jsonl`。一个报告可绑定多个 `case_id`；普通查询默认排除 `quarantined`。旧版/开发版先 `corpus versions` 审计，再显式 `corpus quarantine-version --apply`；工具不自动删历史证据。
- rules-v2 后，旧 manifest 缺 `repack_identity_verdict` 时 `link-candidates` 返回 `status=partial` 与 `migration.next_action`，先 `fxapk corpus reindex --corpus <库>` 重算投影（不改报告字节）；重建后仍缺则该报告从未完成评估，须用当前 fxapk 重新分析，不能把"未评估"改写成 `unknown`。
- 案件级 IOC 索引只接收至少一条显式 `case_evidence` 的 `Lead.source_refs[]` / `Endpoint.evidences[]`。
- 跨平台主体锚（manifest `platform_anchors`，旧库须 `corpus reindex` 才补齐）：Authenticode 签名者只在本地验签通过（叶子证书公钥对本映像摘要的签名成立；不校验信任链与吊销）时计强锚，未验签、RD11 公共脚手架证书与白加黑宿主的签名 / PDB 只作 0 分排除证据；PDB GUID、Go 构建身份（主模块 + 本地 replace / 凭据类 `-ldflags -X` 指纹；公开 fork 与版本号注入不计；同一份共享 `.so` 派生的不再另计一个家族，记 `shared-native-component`）、iOS TeamIdentifier / 企业签团队、UDID 集合哈希（描述文件设备表被截断时不计）、`建议调证` 档的商户号真值各计强锚。企业签团队、PDB、Go 构建、UDID、商户号跨 4 个以上互不相关样本群与案件共享时按广域锚封顶 49。`passive_ja4` 在库内出现于 5 个以下样本时作 4 分 / 对、上限 8 分的弱佐证，不解锁任何封顶，也不计入家族数；更常见的列为 `common-tls-stack` 排除证据。
- 规则合约随上条变更（`feature_schema_version=1.4`、配对特征 1.3）。仓内 RD7 校准与 ML 挑战者模型已按新合约在合成基准上重训（`real_case_ledger_used=false`）；校准只调原 11 项权重，`build_identity` / `payment` / `device`（45）与 `passive_ja4`（4/值，上限 8）固定取规则基线，所有封顶不变，`rank_link_candidates_advisory` 仅作参考排序。
- corpus 关系索引使用 `relation_index_version=evidence-admission/1`；缺少标记的历史关系保持 unknown，只有显式 `corpus reindex` 才重建索引，报告原始字节不改。证据准入按 occurrence 和用途分别评估：静态候选不代表运行时观测或业务归属。
- `corpus migrate-catalog` 把旧 `manifest.case_id` 迁到 `catalog.jsonl`：先 dry-run，再 `--apply`。**迁移不可回滚，`--apply` 前整目录备份**——`corpus restore` 恢复的 manifest 会被 catalog 立刻重新物化，手删 `catalog.jsonl` 则整库 fail-closed。
- `corpus regress` 把旧报告的缺失值或 `null` 视为未求值。结构异常单列计数，即使另一版报告不可读，也不把异常当作可见性结论发生变化的证据；默认仅列有变化的样本，用 `--all` 可查看其他样本哪一版异常。新版求值不再可用（缺失或结构异常）仍需复核。缺少受限主张列表不等于显式空列表；报告原始内容不变。若已保存的 Java 全量声明与可核验的 JADX 截断回执冲突，回归比较与 HTML/digest 一样保留受限主张；索引仍记录保存时的指纹。
- `corpus reconcile` 默认只读列计划；`--apply` 只新增不可变报告或并入案件关联，字节冲突、隔离记录或包哈希变化非零退出。Phase 2 始终消费精确 package 哈希。
- 语料库查询分流：`load_materialized_manifest` 默认以 `DERIVED_INDEX_MIN_ROWS=256` 为阈值——小库直接在内存中流式读取权威 `manifest.jsonl` 与 `catalog.jsonl`（避免每次调用的 SQLite/WAL 与目录 ACL 开销），大库在受支持的 SQLite 版本上使用 WAL 派生索引；50 行与 1,000 行语料库已验证输出逐字节一致。由于小规模 CLI 耗时结果参差，不宣称全局端到端加速。
- 被动 JA4 / JA4S / JA4X 命中均属于弱语料共享线索（不改动 `relation_index_version=evidence-admission/1` 且抑制常见栈），不能据此直接判定同一主体。若需向本机 MCP 宿主只读暴露语料库，见下方可选 `fxapk-mcp` 插件说明（启动时显式指定 `--corpus-root`，无联网、无写入，零写入核验复用既有派生索引并可回退权威 JSONL；正式 PyPI 不包含可选插件）。

## 阶段间证据契约与四种状态

Phase 1 产生报告、附件和不可变 `case-package.json`；Phase 2 只读校验，产生独立 `case-review.json`，不得覆盖 Phase 1。建包固定三个复现锚点：64 位十六进制 `sample_sha256`、非空 `tool_version`、16 位十六进制 `ruleset_digest`，缺少或 `unknown` 占位时拒绝建包。

- `package_integrity`：manifest、路径边界和附件哈希是否一致
- `analysis`：分析器/流水线是否完整运行
- `closure`：运行时、归属与调证对象是否闭环
- `review`：精确 package 哈希是否被接受、要求修改或已失效

四者不能互相推出；报告或附件变化后旧复核显示 `stale`。`closure=complete` 要求主目标五层（运行时、资源登记、BGP 宣告、托管分发、最终归属对象）都有证据；前面套着 CDN、源站未定位的不判 complete。缓存或导出的 `complete` 声明经安全投影时，还要求每个目标至少有一条用途准入通过的运行时接触证据；这只是最小一致性校验，并不证明其余闭环条件满足或替代逐层核验。

`network_topology`（报告 attribution 与 digest 段，digest 最多 20 条，域名解析子 IP 只用父/子序号，不回显端点原值）是被动路由观测参考，不参与 closure；未配置或非 hit 不影响 closure。读法：`completeness=partial` 不否定 `hit`，顶层 `observed_at=null` 表示 network-info 无文档化观测时间；`observed_upstream` 与 `adjacent_presence`（`verification=observed_not_verified`）是 AS-path 观测邻接，不证明转接合同；`facility_count`/`exchange_count` 是 PeeringDB 中该 ASN 的设施/IX 公开存在，不是目标物理位置；ASN、IRR、RPKI 不识别应用运营者。

closure 的 origin 层若带 `candidate_review`，未绑定报告内核验证据的自述元数据恒为 `no_verifiable_source`（来源绑定与授权均未核验），不能升级 `missing` 的 origin；仅当引用携带与报告内 `meta.origin_checks` / `active_observation` 匹配的 `check_id` 或 `observation_sha256` 时投影 `source_binding="report_bound"` 与对应 `candidate_matched` / `confirmed` 状态。文书在受文机关与已有 CDN/分发服务商精确匹配时附源站候选复核节，不泄露未绑定候选原始地址。

证据化可操作性（`assess_evidenced_actionability`）、离线调证回执链（`fxapk case ingest-return` → `meta.subpoena_return_chain`）与解码溯源（`meta.control_chains`、`meta.crypto_recipe`）同样遵守 fail-closed 边界：可操作性仅输出离散就绪等级（`blocked` / `insufficient_evidence` / `review_required` / `actionable_draft_ready`），不评所有权概率、恒需人工授权且阻断旧版 `=[REDACTED]` 脱敏云凭据标记；离线回执导入在 Linux/Windows 上绑定基线报告、本地回执原件 SHA-256 与规范 `claims_sha256` 封签并独占原子写新报告，拒绝清单原始自述字段（`SELF_ASSERTION_REJECTED`），已核验待办跳可经 `confirmed_pending_hops` 生成下一跳协查函，子回执核销父待办跳并回填 `resolved_operator` / `resolved_origin`，仅在全链核验完结且所有闭环门禁满足时有条件将 `partial` 晋升为 `complete`（篡改或未封签记录在读取投影中回落为 `review_only` / `unverified`）；解码溯源仅保留规范摘要、步骤/算法形态枚举、归因与截断标志及缺口码，`runtime_observed=false`，参数完备且带确定性密钥/IV（或 ECB/GCM）的 `javax.crypto.Cipher` 与次级配方设为 `decode_eligible=true`（动态/缺失/歧义参数仍保持 `decode_eligible=false`），脱敏视图不返回密钥、IV、AAD、明文、URL、成员路径或原始后端。

报告 schema 1.2 起每条 Evidence 带 `scope`：`case_evidence`（当前案件直接证据）、`batch_reference`（批量/跨案参考，只辅助复核，不能升级为"建议调证"或满足 closure）、`legacy_unspecified`（旧报告迁移）。该资格闸作用于摘要、调证函、IOC、JSONL 和 HTML/PDF；`--only-investigate` 排除参考值。闭环同走安全投影：声称 `complete` 但目标清单为空按 `failed` 消费，任一目标无显式 `case_evidence` 只能按 `partial` 消费；Phase-1 建包直接拒绝虚假 `complete`。`evidence_scope` 不能用 `lead restore/replay` 撤销。

持久化 JSON 拒绝 `NaN` / `Infinity`，失败不覆盖已有报告。

### 证据来源与准入

报告 schema 1.3 的 Evidence 可携带 `provenance`、`locator`、`structure_status`、
`reference_status`、`reachability` 与 `suspicions`；仅在真实来源和坐标同时存在时输出
稳定的 `occurrence_id`。旧报告缺少这些字段时保持 unknown/空值，不补造定位。

证据准入按 occurrence 和用途分别评估：`passive_enrichment`、`lead_priority`、
`closure_candidate`、`dex_query`、`model_summary`、`corpus_relation`；判定结果为
`allowed`、`review` 或 `blocked`。某个值获准不代表同值的其他引用也获准。静态候选不等于
运行时观测，也不证明业务归属。

`report-review` 每条线索按原序列出前 128 条引用，`sources_omitted` 记录未展开数量。
事实复核按用途核对全部引用，`source_groups` 按可用依据的来源分组去重。可在原始 JSON
的 `leads[].source_refs` 和同一网络端点的 `endpoints[].evidences` 回查位置。
仅有 `reference_limit` 不影响双向业务判定。若运行观测、关联或流量检查达到上限且
尚未核实同连接双向业务，复核结果会同时标记 `claims.bidirectional=false` 和
`claims.bidirectional_incomplete=true`。此时仍需复核，不能据此断定没有双向业务。

### 两组别混淆的字段

- `visibility`（样本内容看不看得见）vs `analysis_status`（工具跑得顺不顺）：分析器全成功与 DEX 是壳、六条结论都不能下可以同时成立。`blocked_claims` 点名哪些结论不能下，`next_actions` 说怎么补。
- `repack_identity`：`self_built` 仍须排除公共 SDK、壳与共享设施；`repack_suspected` 时继承与新增范围未定，须与官方同版本包差分。`repack_suspected` 默认隔离可能继承的原厂/SDK 资产（降档为 `待核`），仅对具备明确独立植入/C2 特征的线索（如 `implant_attributed` 溯源、RD8 隔离分叉非品牌/非 SDK 包前缀、加密远控配置解密/`runtime-decrypted`、非 CDN 裸公网 IP 或明确远控路径）选择性豁免隔离；`unknown` 人工核。工具只说「疑似重签名」，不说「植入了什么」。

## 输出

- `out/app.html` — 单文件内部证据视图，含原值，外发前另做审核
- `out/app.json` — 完整数据；`report.meta.closure` 含验收结论、五层证据、来源覆盖、缺口与下一步
- `case-package.json` / `case-review.json` — Phase-1 包与 Phase-2 复核记录
- `--fmt pdf` 导 PDF（需本机 Chrome 或 Edge）

输出面向 agent：调证信息进 `evidence_to_obtain` / `notes` / `report.meta`，`digest` 压成低 token 摘要。

`digest` 与 `letters` 仅接受顶层 JSON 对象作为报告输入；非对象 JSON 在写出任何输出前向 stderr 报错并以退出码 1 退出。离线模式（`analyze --offline`、`selfcheck --offline`/`--no-probe`）不执行第三方归属富化、`bgp_topology` 或设备探测，对应归属与运行时层保持未查询/不可用，不自动闭环。

## 解析预算

DEX 解码预算复用既有数量、字符数和快照容量边界；这些边界本身不提供解析进程隔离，
隔离通过以下环境变量单独启用。加载主 DEX、脱壳额外 DEX 与 Split Bundle DEX 时同步执行有界纯标准库静态字符串反混淆（覆盖 StringFog `byte[]`/`byte[]` XOR、静态密钥、Base64+XOR、内联 `fill-array-data` 字节数组 XOR 及 ≤3 步内联算术+密钥 XOR 循环 `inline_arith_xor`，单 APK 硬预算 10s / 65536 方法 / 16384 条，单方法上限 65536 代码单元、单方法内联候选 64 组），恢复记录以标准 `DexStringRecord` 并入既有 `meta.dex_decode_visibility` 计数，不新增顶层 `meta` 键。超长方法、墙钟截断、方法数/条数/候选上限、不可读或格式不支持的 DEX 不会静默跳过：按原因与数量写入 `meta.dex_decode_visibility.deobf_coverage_gaps`（另记 `deobf_largest_skipped_code_units` 与按结果分列的方法数 `deobf_methods_attempted` / `_completed` / `_skipped` / `_interrupted` / `_truncated` / `_not_reached`；被墙钟截断的方法计为中途中断，因候选数、还原条数或数组跟踪上限丢弃部分结果的方法计为资源截断，二者都不计为完成），并使 DEX 可见性降为 `partial`、在判定依据中逐项列出；多种 DEX 覆盖缺口同时存在时，可见性档位仍按规则优先级确定，判定依据逐项列出全部适用缺口且不重复。

可选解析器进程限制通过环境变量启用：必须同时设置 `FXAPK_PARSER_TIMEOUT_SEC` 与
`FXAPK_PARSER_MEMORY_MB`；`FXAPK_PARSER_OUTPUT_MB` 可选，未设置时 IPC 输出上限为 64 MiB；DEX 字符串记录按共享出处表紧凑传输。
任一必需项缺失或配置无效都会失败关闭。限制按一次解析或一次隔离延迟读取分别生效，
不是整次分析的总时限，也不是原生代码沙箱。未配置时维持进程内解析，回执明确标为
`not_enforced`；默认不宣称性能收益。Linux 的内存限制是地址空间上限（RLIMIT_AS），不是
RSS 测量；Windows 使用 Job Object，其强制约束须在 Windows 平台验收；macOS 无法执行所需
内存限制时会失败关闭。

**区分超时范围**：`analyze` 初始加载失败且有解析器回执时，输出独立的 `*.parser-failure.json`，不生成空报告。
报告中的 `meta.parser_execution` 只描述初始加载。后续隔离读取超时见 `meta.file_read_visibility` 的
`reason=parser_timeout`，只代表对应分析器的读取缺口。`meta.analyzer_receipts` 的
`execution=scheduler_timeout` 表示并行短批次到期时该任务未完成。外部调用方超时中断且缺少内层回执时，不能据此判定解析器超时。

## 固定依赖与复现

解析归上游库管，androguard 换版本报告就可能不同。仓里 [`requirements.lock`](requirements.lock) 钉死运行时依赖：

```bash
python -m venv .venv-forensic
.venv-forensic/bin/pip install -r requirements.lock
.venv-forensic/bin/pip install --no-deps .
```

复现旧报告用当时的代码、规则和依赖锁（`meta.dependency_versions` 可核对），并保存检材哈希、参数、外部工具、缓存与原始响应。联网数据和设备状态会变化，固定依赖不保证逐字节相同。

## 从源码改代码

```bash
git config core.hooksPath .githooks
```

hook 扫 staged 新增行，默认阻断疑似真实 IP、凭据、案件人名、联系方式、二开包名、无理由及批量豁免。行内例外须写 `leak-scan:` + `allow` + 逐行理由。已有提交用 `fxapk leak-scan --base origin/master --strict` 核对整个候选 diff。测试数据优先用保留段 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`、`example.com`；无法用保留值触发时用 mock 或有理由的合成夹具。真实地址推上去就收不回来。

代码行为变更本地过 `python -m ruff check fxapk tests`、`python -m pyright fxapk`、`python -m pytest -q`（`dev` extra 包含 `hypothesis` 与 `z3-solver`，用于运行确定性属性测试与 Z3 形式化不变量交叉校验）。

完整的开发约定与流程（CI 安装方式、JADX 固定回归、候选提交、发布证据演练、泄漏扫描细则）见 [DEVELOPMENT.md](DEVELOPMENT.md)。

## 合规边界

仅用于授权范围内的安全研究与分析，不提供攻击或漏洞利用功能。默认被动：境外服务器只做被动归属（RDAP / WHOIS / DNS / ASN / CT），不主动访问样本业务 URL，但 DNS 查询可能被观察。少数要向目标发请求的能力默认关闭，按显式授权参数启用；`capture-web` 需 `--authorized` 且只在目标与允许清单内做有界 GET。`probe-target` 默认只生成计划，需 `--execute --mode authorized-active` 且目标在报告与 `--allow` 清单内才发起最多 6 次有界连接，结果不构成 Origin 或 App 接触证明。脱壳只针对样本自身，在授权分析机上进行。

## 报告前材料

```bash
fxapk case source-catalog --category all                      # 只读来源目录，不发查询
fxapk case provider-plan private/report.json --out private/provider-plan.json   # 服务商角色复核队列
fxapk case package private/demo/pkg/report.json --case-id DEMO --producer analyst --out private/demo/pkg/case-package.json
fxapk case prepare-materials private/demo --out private/demo/pre-report.json
```

`review_required`、`partial`、`failed` 均不是完成确认。三轮抓包分别留档，不跨轮拼接计数。详见 [PRE-REPORT-WORKFLOW.md](PRE-REPORT-WORKFLOW.md) 与 [ARCHITECTURE.md](ARCHITECTURE.md)。

## Android 实时投屏

`auto`、`capture`、`analyze --dynamic` 和 `batch` 的真机动态阶段默认开启 `--mirror`。新版 Android UI 插件的 `ui run-plan` 也支持投屏。纯静态分析不会打开窗口。加 `--no-mirror` 可单独关闭投屏，`--no-android-ui` 只关闭交互插件。

从 [scrcpy 官方仓库](https://github.com/Genymobile/scrcpy) 获取客户端并保留配套文件。将客户端所在目录加入 PATH，或在 [fxapk-tools.json](tools/TOOLCHAIN.md) 的 `tools` 中填写 `scrcpy` 的绝对路径（Windows 指向 `scrcpy.exe`）。fxapk 会将本次使用的 adb 和设备序列号传给客户端。多设备时，`auto` 和 `batch` 沿用各自选定的目标，单独抓包建议指定 `capture --serial TEST_SERIAL`。无法确认目标、工具缺失或投屏失败时继续解析。

窗口显示**整个手机屏幕**，含通知和切换到其他应用后的内容。scrcpy 会通过 adb 在设备上临时运行服务端，请确认设备和屏幕展示已获授权。仅观看画面，不转发键鼠输入、音频，不自动亮屏，不录像。视频最长边上限 1280 像素，目标帧率上限 30 fps。受保护窗口可能显示黑屏，自动点击不一定显示触点。

同一次 `auto` 的多轮采集共用一个窗口。手动关窗不会中止解析或在下一轮重新弹窗。任务结束或取消时仅清理本次启动的投屏进程。已有截图和报告仍按原规则保存，投屏画面不会加入证据包。

## 可选 Android UI 插件

`fxapk-android-ui` 提供 `ui capabilities` / `ui snapshot` / `ui run-plan`；设备命令显式 `--serial`，观察/计划还须 `--package` 与新的 `--out`。`auto` 与 `capture` 默认 `--android-ui`（可用 `--no-android-ui` 关闭），仅在真机动态采集路径惰性发现插件（纯离线命令零开销），并自动执行 Root 目标 UID WebView CDP DOM 采集接入侧载双平面评估。截图、布局与诊断可能含原值。见 [ANDROID-UI.md](ANDROID-UI.md)。

## Flutter 与 Hermes 安装

要识别 React Native 默认路径下的 HBC、解析新版 HBC 或统计 Flutter 字符串，请从**同一份当前源码**安装核心和所需插件。只更新插件或沿用旧发行包（如 v2.5.1）无法获得全部功能。请在全新 Python 3.11+ 虚拟环境中，从仓库根目录运行：

```bash
python -m pip install . ./plugins/fxapk-hermes ./plugins/fxapk-flutter
```

安装时 pip 可能联网下载依赖。`analyze --offline` 关闭第三方归属查询；对常规 Android APK 仍可能启动本机 ADB 并探测设备，非 Android（iOS / Windows）样本全程零 `adb` 探测；静态检查不要求连接真机。

## 可选 Flutter AOT 插件

`fxapk-flutter` 对识别为 Flutter 的样本做离线 AOT 静态分析：完整 Blutter/Docker 离线容器反汇编仅支持 Android ARM64 APK；在 `--flutter auto` 免 Docker 静态回退（`mode="aot_static_only"`）下，支持 Android ARM64 `libapp.so`（未配置工具链时）、配对 iOS `.ipa` 内 `Payload/<App>.app/Frameworks/App.framework/App`（配对 `Flutter.framework/Flutter`，不含解包 `.app` 目录）以及 Windows 桌面便携 `.zip` 内 `<root>/data/app.so`（配对 `<root>/flutter_windows.dll`，`windows_isolate_heuristic_scan`）的有界启发式静态 URL 与中文业务词候选提取。`analyze` 的 `--flutter auto`（默认）/ `off` / `required` 控制该阶段，`required` 未成功时保留报告并退出 4；`--flutter-toolchain` 指定本地 toolchain.json（缺省读 `FXAPK_FLUTTER_TOOLCHAIN` 或 `~/.fxapk/flutter/toolchain.json`）；`--flutter-timeout` 范围 1–1800 秒、默认 300，只约束单次容器运行，不是整条流水线的时限。`auto` 命令没有 Flutter 选项。缺插件或工具链时记录覆盖缺口，不自动安装。`analyze` 还会核对解析期快照与最终指纹：输入文件在分析期间被改写时，保留快照绑定的报告并以退出码 4 结束（`--flutter auto` 同样适用）。

```text
fxapk analyze sample.apk --offline --flutter auto --out analysis
fxapk analyze sample.apk --offline --flutter required --out analysis-required
fxapk flutter analyze sample.apk --out flutter-result
fxapk flutter query flutter-result --symbol UploadService.uploadContacts
fxapk flutter query flutter-result --text contacts
fxapk flutter attach flutter-result --report analysis/sample.json --out new-revision
```

`attach` 要求报告 `meta.sample_sha256` 与证据包绑定的 APK 哈希一致，输出必须是新目录；原报告字节原样保留为 `source-report.json`，不重算 lead 分级与闭环。流水线阶段还会为 Flutter 静态提取出的 URL 同步派生去重后的伴生 `domain`/`ip` 端点（`derived-native` 非直接证据），使纯 Flutter APK 在 `report.leads` / `digest.leads` 中生成 `review` 档线索且不触发自动联网富化。缓存与清单哈希只证明字节一致，不证明内容真实。查询与证据包未脱敏。配置、缓存键与支持范围见 [plugins/fxapk-flutter/README.md](plugins/fxapk-flutter/README.md)。

**只看字符串覆盖**：`fxapk flutter unicode-coverage libapp.so` 只读 Windows 本地固定磁盘上的单个文件，无需 Docker 或 Blutter。仅支持[已验证的 8 种 Dart 3.2.6–3.12.2 压缩指针快照布局](plugins/fxapk-flutter/README.md#raw-unicode-coverage-index-5)（Android ARM64）。`partial`（退出 0）只返回状态、原因和三项计数：isolate 中的 canonical 字符串、UTF-16LE 对象、含基本汉字的对象；不输出原文或偏移，不代表业务覆盖率。单文件检查返回 `unavailable` 时退出 1，不返回计数；参数数量错误退出 2。

## 跨平台静态分析（iOS / Windows）

`fxapk analyze <路径> --offline --out out` 按单文件描述符与魔数自动识别并路由以下非 Android 形态（纯标准库有界静态解析，不执行样本，零 `adb` 探测，拒绝符号链接/重解析点，`--dynamic` 与 `--extra-dex` 退出码 2）：

- **iOS**：`.ipa`、`.app` 目录、Mach-O（含 Fat 通用二进制）、`.mobileprovision` / `.mobileconfig` 描述文件；输出 `meta.ios_bundle`（含 `main_executable` 成员、SHA-256 与大小）、证书、URL Scheme / Associated Domains、`IOS-PAYMENT-SCHEME-HIJACK`、无扩展名文本按内容准入与跨端候选。
- **Windows**：`.exe`/`.dll`（PE32/PE32+/.NET/Go/Rust/Electron ASAR/PyInstaller）、解包目录、`.msi`（MS-CFB v3/v4、MSI 表、CAB `NONE`/`MSZIP`、`\x05DigitalSignature`）与便携 `.zip`（含 `.lnk`/`.url` 快捷方式、同目录/MSI 伴生非系统导入 DLL 侧载检测与前 2 个未签名/异签伴生 DLL 字符串提取）；输出 `meta.windows_pe`、`WIN-DLL-SIDELOADING-PAIR`、`WIN-MSI-CUSTOM-ACTION-SCRIPT`、`WIN-LNK-SUSPICIOUS-LAUNCH`、`WIN-SCRIPT-PERSISTENCE`（含 PowerShell `-EncodedCommand` 解码）与自解压覆盖缺口 `pe_installer_overlay_unextracted`，以及 Authenticode `SIGNING` 线索（PE 执行本地映像摘要与叶子证书公钥验签 `pe_static.authenticode_verification`，嫁接证书判 `unverified:image_digest_mismatch`，仍不在线查 CA 信任链/吊销；MSI 外层 `\x05DigitalSignature` 仍标 `cms_envelope_unverified`，正式核查前请用 `Get-AuthenticodeSignature` 或 `osslsigncode` 复核）。
- 本地 `report.json`、HTML、CSV 与 `letters` 保留全部提取原值；默认有限脱敏仅适用于 `digest`（`--redact`）与只读 `fxapk-mcp`。

## 可选 Hermes 与本地 MCP 插件

`fxapk-hermes` 不发布到 PyPI。见[同源安装](#flutter-与-hermes-安装)和[支持的 HBC 版本](plugins/fxapk-hermes/README.md)。

- **单个文件**：`fxapk hermes inspect local.hbc`。`python -I` 隔离子进程静态解析字符串表，不执行字节码；`--timeout` 默认 30 秒（1–300 秒）。
- **单个归档样本（APK / Split / IPA）**：`fxapk analyze sample.apk --hermes auto --out rn-out`。默认 `auto`（已安装 `fxapk-hermes` 且在 Android APK、Split（`.xapk`/`.apks`，按 `split_bundle.file_sources` 定位含 HBC 分包（最多扫 4 个，超出的记 `split_hermes_members_not_scanned`）并核验 `container_sha256` / `member_sha256`）或 iOS `.ipa` 检测到 HBC v84–v99 字节码时通过离线 `python -I` 子进程自动静态解析，允许与默认 `--online` 同用但不触发在线富化；`--hermes off` 关闭；与 `--dynamic` 同用时，静态阶段与脱壳重分析沿用同一 `--hermes` 取值（显式 `off` 不被重新启用；`fxapk auto` 命令无此选项，固定 `auto`）；`required` 在该阶段非 `ok` 时保留报告并退出 4）。
- 优先检查 `.hbc`，再检查 Android APK 中的 `assets/index.android.bundle`、`assets/**/*.bundle` 与 iOS `.ipa` 中 `Payload/<App>.app/` 下的 `.jsbundle` / `.bundle`（须通过 HBC 头校验，跳过普通 JS）。`meta.hermes_analysis` 记录检查结果、版本和主机候选（`host_only=true`，`digest` 仅投影计数与白名单缺口码、不输出原始 URL/查询串），同时向本地 `report.json` 的 `endpoints` 写入保留完整 `scheme://host:port/path?query`（仅剥离 `#fragment`）的 URL 与伴生 `domain`/`ip` 静态候选（`derived-hermes`，`runtime_observed=false`），自动映射为 `review` 档 Lead，始终与直接证据隔离，不作为运行时、自动富化或闭环证据。

- `fxapk-mcp`：本机只读 MCP stdio 服务，启动时必须由操作者显式传入 `--corpus-root <语料库目录>`（如 `fxapk-mcp --corpus-root /path/to/corpus`），仅暴露 8 个只读脱敏查询工具（`corpus_match`、`evidence_slice`、`blocked_claims`、`five_layer_attribution`、`provider_roles`、`evidenced_actionability`、`subpoena_receipts`、`decode_provenance`），无网络监听、无写操作，严格白名单投影且不返回原始目标、受文方、保管编号、路径或密钥/IV/AAD/明文，并通过独立校验在 `mode=ro&immutable=1` 下零写入复用既有已完成 checkpoint 的派生 SQLite 索引（缺证明、存在 WAL/SHM/journal 旁文件或任意不一致时透明回退权威 JSONL）。建议搭配同源匹配核心以使用全部 8 个工具（旧核心缺少对应 API 时 `provider_roles`、`evidenced_actionability` 或 `subpoena_receipts` 返回 `unavailable`，其余工具不受影响）。不发布到 PyPI，安装与约束见 [plugins/fxapk-mcp/README.md](plugins/fxapk-mcp/README.md)。

## License

[MIT](LICENSE)

### 新报告的版本来源记录

pipeline 新生成的报告在 `meta.tool_version_provenance` 保存版本观察：
`effective_version` 对应原有 `meta.tool_version`；`selected_source` 为
`distribution`、`source` 或无法对应当前解析结果时的 `unknown`；`source_version`
是随源码和 wheel 携带的构建声明，`distribution_version` 是已安装分发元数据。
缺失值为 `null`，`distribution_status` 区分 `available` / `missing` / `invalid` / `error`。
`consistency` 为 `consistent` / `conflict` / `unverifiable`，缺少任一版本证据不算一致。
冲突时每份新报告生成边界记录一次警告，提示检查该字段和 `selfcheck`。

这只是版本声明的一致性记录，不证明源码未修改或发行构建可信。原有 `tool_version`
仍优先使用分发版本，corpus 身份与入库策略不变。读取、导出旧报告不会用当前环境补填
此记录，也不迁移、重键或重写历史证据；旧报告没有该字段表示当时未记录。

## 离线跨阶段基础设施线索

`intake-fetch` 在 `intake.json` 的 `cross_stage_infrastructure` 中输出候选主机与端口、资源与证据位置的归档内摘要，以及两端证据摘要；默认回执不输出原始路径。对象存储下载与包内更新配置须有相同主机、端口和命名空间。网关响应和包内配置须指向同一完整路径。只核对已通过校验的原包和完整网页材料。`--reference-apk` 可用本机已知原版排除字节相同的配置。每条结果只表示有离线互证的基础设施线索。真机业务流量和源站归属各自需要独立证据。在同时安装两仓的环境中设置 `FX2_REQUIRE_PUBLISHED=1`，运行 `pytest -q tests/test_joint_handoff_corpus.py` 即可用本机 CLI 重放同一批 20 个合成边界归档。
