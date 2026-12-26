# 分层与兼容边界

本文描述分层、运行契约和兼容边界。修改特殊分支前先读历史、注释与回归，不能仅以"重复"为由删除已有保护。

`digest` 与 MCP 的 `blocked_claims`、`five_layer_attribution` 共用已保存 RD6、RD8、RD9、RD11 元数据的只读投影。MCP 在报告验证和视图成功后附加该段，旧核心缺少投影时省略。

## 依赖方向

1. `core/models`、`source_status`、`json_contract`、`json_io`：共享结构、有限 JSON、大小/深度边界
2. `analyzers`、`dynamic`、`enrichers`：各自采集；采集层不得依赖 Phase2 或 CLI
3. `core/enrichment`、`enrichment_budget`：执行准入、有界并发、逐来源状态；失败不等于无记录
4. `core/closure`、`provider_review`：证据层与服务商角色核验；资源持有者、BGP、承载、CDN、运营主体不混同
5. `core/phase2`：不可变包清单、覆盖审计、运行历史、冲突复核、报告前材料组合
6. `commands`：参数和输出适配；报告渲染不反向决定证据是否成立
7. `plugins/`：可选插件经 `fxapk.plugins` 入口白名单加载（`android_ui`、`rea`、`flutter`、`hermes`、`ebpf`）；`fxapk-hermes` 以 `python -I -m fxapk_hermes.worker` 隔离子进程（`proctree.run_owned`）离线静态解析 Hermes bytecode v84–v99，`analyze` 默认 `--hermes auto` 在 Android APK、Split（`.xapk`/`.apks`，按 `split_bundle.file_sources` 定位含 HBC 分包并核验 `container_sha256`/`member_sha256`）与 iOS `.ipa` 检测到 HBC 字节码时自动静态提取（产出 host-only `hermes_analysis` 元数据并在本地报告保留完整 URL 与伴生域名/IP 的 `derived-hermes` 静态候选，`digest` 仅投影计数与缺口码，`runtime_observed=false`，严格隔离于直接证据与自动富化；`analyze --dynamic` 的静态阶段与脱壳重分析沿用同一 `--hermes` 取值，`auto` 与 `batch`（逐个调用 `auto.run`）固定 `auto`）；`fxapk-flutter` 负责 Android ARM64 离线 Blutter/Docker 容器分析，以及在 `--flutter auto` 下对 Android ARM64 `libapp.so`、配对 iOS `.ipa` `Frameworks/App.framework/App` 及 Windows 桌面便携 `.zip`（`<root>/data/app.so` + `<root>/flutter_windows.dll`）的免 Docker 静态候选回退；`fxapk-asc` 不走 registry，由 `dex_query` 发现后以 `python -I -m fxapk_asc.worker` 隔离进程调用；`fxapk-mcp` 不走 `fxapk.plugins` registry，作为独立只读 MCP stdio 服务（`fxapk-mcp --corpus-root <dir>`）直接有界读取语料库（8 个只读脱敏工具，新增的报告级视图为 `evidenced_actionability`、`subpoena_receipts`、`decode_provenance`，均不提升闭环、无网络监听、无写入；仅在通过权威 JSONL+catalog 独立核验、逐行认证且无 WAL/SHM/journal 旁文件时以 `mode=ro&immutable=1` 只读复用既有已完成 checkpoint 的派生 SQLite 索引，否则透明回退权威 JSONL；建议搭配同源核心以使 `provider_roles` 可用）。坏插件不得拖垮核心命令；已安装的 REA 与 eBPF 默认按命令懒加载启用（核心冷启动零导入，可用 `FXAPK_DISABLE_REA=1` / `--disable-rea` 或 `FXAPK_DISABLE_EBPF=1` / `--disable-ebpf` 显式禁用）；eBPF 的 `capabilities` 与 `locate-offsets` 保持纯离线零子进程静态核验 ELF 偏移，显式 Root 采集 `ebpf collect` 须授权真机执行

层级 AST 守卫覆盖采集层反向依赖。`run_review` 是纯数据审阅，`preparation` 负责组合；`json_io` 不接受证据身份、不做包 PASS，哈希核验由证据层负责。

内部模块化拆分保持原对外符号再导出与单向依赖：
- `core/hub`：`StageHub` 顺序阶段注册、取消检查点与单调阻塞状态发布，任一阶段发生自身或嵌套 `KeyboardInterrupt` 取消后，该阶段及后续阶段均不再发布运行或成功记录。
- `core/coverage_lattice`：类型化阶段回执（`StageReceipt`）与单调最坏缺口 `join`（`INPUT_GAP_RANK`：`partial < unavailable`；`STEP_GAP_RANK`：`skipped < error`；同级非零缺口保留较早回执），供 `core/pipeline`、`core/visibility`（含声明式来源可见性规则表，无信号记 `unknown`）、`dynamic/merge` 复用，防止后段成功抹掉前段缺口。
- `core/jadx_ast`：可选 `tree-sitter` / `tree-sitter-java`（`jadx` extra，校验支持版本区间）Java AST 声明与调用提取后端，受每字节节点预算约束；不可用、含 `ERROR`/`MISSING` 或超预算时返回 `None` 并退回既有正则路径。
- 跨平台静态摄入与解析边界：`core/sample_intake` 与 `core/sample_loader` 按单文件描述符与魔数检测路由 Android（APK/XAPK/APKS）、iOS（`core/ios_loader`、`core/macho_static`、`core/cms_pkcs7`、`analyzers/ios_bundle`）与 Windows（`core/windows_loader`、`core/pe_static`、`core/asar_pyinstaller`、`core/msi_ole_loader`、`analyzers/windows_pe`），非 Android 路径零 `adb` 探测，显式拒绝 `--dynamic` 与 `--extra-dex`（退出码 2），并复用同一四步线索链与可见性缺口格；PE Authenticode 执行纯本地映像摘要与叶子证书签名核验（`pe_static.authenticode_verification`），目录/ZIP/MSI 支持伴生 DLL 侧载字符串提取，NSIS/Inno/7z 自解压附加层显式登记 `pe_installer_overlay_unextracted`，超大 `.ipa` 与便携 `.zip` 在启用 `parser_worker` 隔离会话时支持按需有界懒回读。
- 离线资源与语料库边界：有界离线 UniApp/DCloud 分析器只读 `assets/apps/__UNI__*/www/` 约定文件，在既有预算内完整遍历配置子树并保留原始 URL 路径与查询参数，且对无 `www/` 目录的编译态 `uni-app x` 提供内存 DEX 常量池回退提取；离线厂商调证受理目录（`rules/provider_subpoena_catalog.yaml`）仅对正向观测角色附固定取证清单；证据归档重复索引项返回结构化错误，Phase-1 路径校验拒绝 `..` 父目录段；`core/corpus.load_materialized_manifest` 按 `DERIVED_INDEX_MIN_ROWS=256` 在流式读取 JSONL+catalog 与 SQLite WAL 派生索引之间确定性分流（50/1,000 行语料库验证逐字节一致；小规模 CLI 耗时参差，不宣称全局加速）。
- 六大核心门面与命令模块拆分（均经原入口兼容再导出）：`core/apk`（`_apk_dex`、`_apk_manifest`、`_apk_split`、`_apk_streaming`）、`core/corpus`（`_corpus_bridge`、`_corpus_manifest`、`_corpus_store`、`_corpus_verify`）、`dynamic/capture`（`_capture_floor`、`_capture_frida`、`_capture_procs`、`_capture_proxy`、`_capture_pull`、`_capture_quality`）、`dynamic/pcap_ingest`（`_pcap_attribution`、`_pcap_dns`、`_pcap_flows`、`_pcap_ledger`、`_pcap_tls_quic`、`_pcap_wire`）、`dynamic/merge`（`_merge_databases`、`_merge_dead_drop`、`_merge_decrypt`、`_merge_ebpf`、`_merge_envelopes`）与 `commands/`（`analyze_cmd`、`case_cmd`、`dynamic_cmd`、`probe_cmd` 及消除 `commands/web` 反向依赖的 `_shared`）。

## 证据存储

`core/evidence_archive` 统一 ZIP64/Zstd 与 DEFLATE 的有界读取、路径约束、原字节哈希和原子发布；`core/evidence_output` 管理四个采集/处理入口的专属暂存与失败回执。成员先验后用，外部引用不回退本机；案件验包和 corpus 入口完整临时展开后复用原门禁。归档输入分析/复核的存储状态进入 report/digest/HTML，输出归档状态见控制台及旁侧回执，均不改写业务终态、closure 或 review。新包记录原 schema，验包兼容原版本与确定的迁移版本，升级不要求重写原包。详细契约见 [EVIDENCE-ARCHIVE.md](EVIDENCE-ARCHIVE.md)。

## 富化执行

- `case source-catalog` 返回带核验日期的产品目录，不读密钥、不验证套餐、不执行查询。
- `case close --max-source-calls 32` 是运行级预算，单位是"富化器调用"，不是 HTTP 子请求、服务商积分或跨进程账户日额度；主目标与其解析 IP 共用，失败仍消耗。
- `FXAPK_HTTP_RATE_LIMITS` 在有界 HTTP 客户端前做可选准入；同一 group 的多个 origin 共享滚动窗口、在途数与 429 冷却。只约束单进程内置客户端，不是账户全局保证。拒绝 requests 隐式跟随重定向；等待上限 60 s，Retry-After 超出则暂停。
- FOFA 沿用 `FXAPK_FOFA_URL`（HTTPS 基址或完整端点），禁止 URL 内嵌凭据、禁止降到 HTTP、不跟随跨地址重定向发送密钥；第三方中转是另一数据接收方，配置前须确认允许向它提供目标标识。传统 11 列与增强画像分别记录，同属一个来源。
- Hunter：默认先读账户免费余额并在本机账本预留（每日 500 积分，UTC+8）；`free_only` 模式因服务端控制未核实而在请求前返回 `disabled / free_only_billing_unverified`。不借第三方 SDK 字段推断余额，不多账号绕配额。
- `bgp_topology`（IP 端点，被动）：只查 RIPEstat 与 PeeringDB 两个固定 HTTPS origin，不连目标、不做主动测量、不递归扩散；两个 origin 都须在 `FXAPK_HTTP_RATE_LIMITS` 显式配置，否则请求前记 `disabled`。每端点最多 14 个请求、单响应 2 MiB，`--offline` 下不运行。结果经 `attribution/models.project_network_topology` 类型化投影为独立的 `network_topology` 层（前缀须覆盖端点），不进五层归属、`service_operator`、closure 或排序。它只在 `case close` 与 `enrich batch` 运行（`case_close_only`，普通 `analyze` 即便开深度富化也只记 `deferred_case_close`）；结案时非 hit 状态移入 `supplemental_source_status`，不作为结案门控。
- `hit` 与 `completeness` 是两件事：有效且绑定的已发布路由可为 `hit` 而 `completeness=partial`。network-info 没有文档化的观测时间，顶层 `observed_at` 恒为 `null` 并记缺口；RIPEstat 响应信封 `time` 不是路由观测时间。IRR 与 ASN 邻接两条腿只取各自文档化的 `query_endtime`/`query_time`（`irr.observed_at`、`upstream_observed_at`）。
- 源站候选人工复核（`origin_candidate_review`）：只读取报告中已提供的元数据，不发现、不查询；只与同一报告内的 `origin_checks`、`active_observation` 比对，不跨报告关联。投影 `core/origin_projection.project_origin_candidate_review` 默认为 `status=no_verifiable_source`、`source_binding=unverified`、`authorization=unverified`（授权仅为报告自述依据，未核验），只保留有界计数 `unbound_reference_count`（≤8）与 `truncated`；只有引用携带与本端点 `origin_checks` 绑定的 `check_id`，或与 `active_observation` 匹配的 `observation_sha256` 时，才投影 `source_binding=report_bound`、`status=candidate_matched`/`confirmed` 与 `bound_reference_count`（`authorization` 仍为 `unverified`）；closure 中该摘要只挂在 origin 的 `candidate_review` 上；文书复用同一投影函数并另可匹配 `meta.origin_checks`，结果可能与 closure 中的不同；不读取或复制候选地址、主机名、备注，不填 `origin.ip/ips/status/confirmed`；未核验的候选复核不能把 `missing` 的 origin 升级，也不改变任何已独立确认的 origin。
- 不变量：一个来源的失败、无记录或权限不足不能被另一来源的成功抹掉；非法状态值只记该来源失败；本轮预算拒绝不沿用旧 hit。
- 取消：富化调度不改写 `time.sleep`。富化器内的等待要用 `core.enrichment.wait_interruptible`，调度期间它会响应取消；内置限速（`RateController`、ipinfo、crt.sh）都走这一路径，Spamhaus 等待其他线程刷新清单时也按短片检查取消。内置有界 HTTP（`enrichers/_http`）在发起请求前和读取每个响应分块前检查取消，取消后不再发起后续请求；系统解析回退与 python-whois 在发起前同样检查取消，取消后不再发起；已在进行中的单次 socket 读写、系统 DNS 解析和 python-whois 查询要等它返回或超时。直接调用 `time.sleep` 的富化器：单 worker 在调用线程上执行，真实 SIGINT（Ctrl+C）会打断这次 sleep；线程池里的这类富化器要等 sleep 返回后才停下，整批退出时间受它约束。
- 两遍门控：第①遍归属（rdap/whois/dns/asn/icp）形成辖区候选；第②遍只对境外+未知端点收集承载、边缘、Origin 候选（Shodan 为 `case_close_only`，由 `case close` 或 `enrich batch` 调用；crt.sh 与 Shodan InternetDB 免 key 默认开，标 `zero_key_public`，`--offline` 下同样不运行）。不向目标业务服务主动探测。境外/辖区未知基础设施只做被动归属（RDAP/DNS/ASN/CT + 端口与技术栈作识别信号）；`exposure` 技术栈指纹是零网络映射，只作弱候选。
- 历史解析隔离与五层服务商检索路由：`case close` 支持 `--incident-at`，将被动 DNS 历史 IP 隔离在 `historical_resolution_targets`（绝不写入当前解析字段或第 5 层运营主体，闭环恒 `partial`），同步产出 `registration_age`（短命 NRD 标记）、`ct_related`、被动 `JA4S+JA4X` 反代簇 `reverse_proxy_clusters`、纯离线 `origin_check_plan` 与 `meta.closure.provider_routing` 五层服务商检索键（第 5 层严格排除经 `is_edge_layer` 判定的边缘 IP）。

## 动态与 AI 辅助

流程：静态 → 脱壳及重新分析 → PCAP → 通用探针 → 定向采集 → 合并/支持的解密。CLI 默认三轮，`--single-round` 保留单轮；程序化 `auto.run` 需显式开启三轮。三轮观察不等于三次行为修改授权。

- 逐轮保留采集、合并、身份、质量及工件哈希；质量投影只选一个完整观测，不把不同轮次的归属、单向载荷和双向计数拼成完整证明。
- 端点运行时信息按捕获标识保留，每次只投影一个有同轮证据支撑的原始观测；派生证据在去重前带入轮次坐标。
- 第一轮 PCAP 不要求故意未启动的 Frida；后轮失败不替换原始基线。未知身份、坏清单、缺失样本绑定及重复工件不得凭状态汇总获得 complete。
- `capture_adaptation` 为 AI/人工提供有限信号与缺口；建议选择器只接受证据支持的内置观察器 ID，不接受脚本、shell 或外部地址。反调试、证书绑定、native 自定义协议及坏 DEX 都可能留下未解决缺口。
- 真机 `auto`/`capture` 默认惰性启用已安装的 `fxapk-android-ui`（纯离线命令零插件开销，可用 `--no-android-ui` 关闭）并采集目标 UID WebView CDP DOM 回灌侧载评估；UI 截图与布局不在 digest 脱敏范围内。
- 定点恢复是独立入口：`commands/evidence_review` → `dynamic/recovery` → 有界采集子进程 → `analyze --offline --extra-dex` → `core/offline_review/runner`。DEX、模拟与字段恢复使用有界 worker，JADX 另有进程预算。`proc_mem` 不采 JNI；`frida` 仅观察显式 PID/范围与所选模块，不安装或启动样本。
- 采集前置与 root 探测：`capture --mode floor-only` 可不用 Frida 采 floor PCAP，但仍需 adb、root 与设备侧 tcpdump；默认 `capture`/`auto` 要 Frida，亦可通过 `--tls-backend auto|frida|ecapture` 在已部署 `eCapture` 的 Root 真机选用零注入 TLS/QUIC 明文后端。统一 root `su` 探测按 `adbd` → `su 0 sh -c` → `su -c` → `su 0 -c` → `su root sh -c` 兼容多机型，并解析含 MIUI 双开 user 999 与工作资料在内的多用户 UID。
- 自动旁路：Root 设备上 Pass 1（含 3-round 的 baseline `pcap` 与 `probe` 轮）基线可读且判据建议旁路时，默认开启 `--auto-bypass` 自动执行 Pass-2（`antidetect=both`，可用 `--no-auto-bypass` 或显式 `--antidetect off` 关闭），重打包为 best-effort（跳过/失败时直接在原包跑 Pass-2），并将 Pass-2 `runtime_report.json` 经 `capture:<sha256>` 核验并回主报告。`--antidetect` 支持内置 `off`/`java`/`native`/`both`（`native`/`both` 注入纯 Native `native_antidetect.js`）；只有实际注入行为修改 shim 的证据才标 `modified-runtime`（且绝不混入 `OBSERVED_CONTACT_SOURCES`）。

## 公共名称与真实连接目标

域名的排除理由不能自动扩散到连接 IP：公共域名可被排除，独立承载 IP 仍进入自己的研判与富化路径。SNI/Host 是客户端声明，DNS、证书、代理、CDN、NAT 和抓包位置都可能影响对应关系；不一致应保留并按同连接、同时间、同采集来源复核。离线后缀快照（`core/tld_policy` 读取 `rules/cdn_provider_snapshot.yaml`、`rules/private_suffix_providers.yaml` 与独立分发的 `rules/public_suffix_list.dat`）仅做确定性产品角色与租户标注，不推断 Origin、运营者或账户归属；离线受保护云/SaaS 凭据快照（`rules/cloud_credential_providers.yaml`）覆盖 Android、iOS 与 Windows 样本的 DEX、配置与源码资源（含 JSON/TOML/INI/YAML/.env/JS/TS/HTML、`asar/` 解包成员与无扩展名文本、`res/xml/*.xml`、`res/values*/strings.xml` 与 `resources.arsc`），本地报告按 `provider:key=<原值>` 保留原始凭据并路由至云厂商受文主体，默认 `digest` 与只读 MCP 投影仍固定脱敏。

## 材料契约

- HAR 正文以有界共享输入进入配置、重定向与请求配方分析，保留条目、正文哈希及截断信息，不执行 JavaScript；部分正文不能提升为完整页面或连接证据。
- 大文件离线解析：普通 PCAP ≥32 MiB 与离线 WebContext HAR 合计 ≥16 MiB 交由受控子进程，规范结果字节与进程内解析的测试样例一致；校验失败 fail-closed，不回退进程内解析。归档成员 PCAP 与小文件路径不变，边界见 [SECURITY_MODEL.md](SECURITY_MODEL.md)。
- 阶段二 Survey 区分旧式 `unassessed` 与绑定完整的 `phase2-survey/1.0`，字段与资源限制见 [PRE-REPORT-WORKFLOW.md](PRE-REPORT-WORKFLOW.md#survey-输入完整性契约)。
- 网页观察（REA / CDP trace）、DEX 查询回执、native 恢复各自保留原件、哈希与 JSON Pointer；静态线索、xref 和网页候选不晋级为运行时观察。
- `core/fetch_intake` 经可信本机 fxfetch CLI 消费 `fxfetch.analysis-handoff.v1`，验证 ZIP 副本并分路离线分析网页与原始包（APK / IPA / EXE / MSI / ZIP）；不导入 fxfetch 内部模块。`core/offline_review/runner` 统一任务依赖、回执、反馈和报告投影，详细值留在任务回执，`meta.offline_evidence_review` 仅投影元数据。
- 恢复链读取报告顶层 `analysis_status`；子进程错误、不完整报告、零命中和未执行分别保留。`source_binding_verified=false` 不因哈希一致、JADX 输出或模拟成功变真，恢复状态不重算 closure 或 Phase-2 接受。被动 JA4 仅由 `dynamic/_pcap_wire` / `dynamic/pcap_ingest` 从严格长度校验的完整 ClientHello（TLS/QUIC）经 `network/fingerprints.ja4_client` 提取，并由 `core/corpus` 仅从 `location="pcap"` 且 `scope="case_evidence"` 的证据投影入 `manifest_entry.passive_ja4`；跨案重叠（`shared_ja4_sightings`）仅产出弱关联（`strength="weak"`、`meaning="descriptive_compatibility_only"`）并默认抑制常见指纹（`>5` 样本）与默认栈（OkHttp/Cronet/system）；被动服务端 `JA4S`/`JA4X` 同理经 `manifest_entry.passive_ja4s`/`passive_ja4x` 投影并通过 `shared_ja4s_sightings`/`shared_ja4x_sightings` 输出弱关联（严禁在 TLS 1.3 加密记录或 QUIC 上伪造被动 `JA4X`）。

## 验收状态

测试在 HTTP 目标层拒绝外网；wheel 校验用隔离解释器；发布标签须与产物版本一致。CI 同时覆盖确定性 Hypothesis 属性测试、Z3 形式化不变量交叉校验、锁定的 Linux 进程所有权核验，以及覆盖 [发行包清单](tools/release_preflight.py) 中全部 8 个发行包共 16 份归档与 `SHA256SUMS.txt` 的无发布证据演练（`release-evidence-check.yml`，仅上传与回读清单，不发布也不打标签；正式 PyPI 仍仅发布核心包）。完整 CI、公开推送和真机增量验收是独立状态，不以局部通过代替。

以下边界不能用代码测试宣称完成：厂商加固均可脱壳、所有密文可解、所有网址可执行 JS、服务端账户全局积分上限、Hunter 免费积分防付费扣款、第三方中转全部兼容、真实 Android WebView 同窗口采集、Linux 上 Ghidra 分析抽出的 ELF，以及真实主体调证落实。代码发布不变更用户账户或设备权限。

## 2.4 离线复核流

归档交接、PCAP 流窗口、语料跨视图候选和线索排序是独立复核面。窗口留在 PCAP 台账，语料候选由显式查询生成，`digest` 只调整可复核的同级顺序。MCP 仅投影已保存报告，不合并外部台账或重新运行分析。
