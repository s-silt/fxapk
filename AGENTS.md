# AGENTS.md — fxapk 操作指南（给 AI agent）

fxapk 是跨平台调证取证分析 CLI（支持 Android APK/XAPK/APKS、iOS `.ipa`/`.app`/Mach-O/描述文件、Windows `.exe`/`.dll`/`.msi`/便携 `.zip`/目录静态分析，以及 Android 授权动态采集）：按能力门控做证据采集与被动基础设施归属，产出**仍需过证据门的线索（leads）**。本文件只讲怎么跑；项目背景见 `README.md`，命令细节见 `USAGE.md`。

- 案件分析由一个 agent 在本次授权范围内独立完成并自检；资料要么在仓库内、要么由用户提供，不依赖隐含的仓库外资料。
- 不打包 exe/GUI。密钥放项目根 `.env`（已 gitignore）。输出面向 agent：调证信息进 `evidence_to_obtain` / `notes` / `report.meta`，`digest` 压成低 token 摘要。

## Code Review Rules

每轮 GitHub Codex Review（含复审）都须先阅读并遵循 [REVIEW.md](REVIEW.md)。

## 1. 执行、授权与完成边界

- 用户已要求实施且范围明确时，完成必要调查后直接执行；用户要求先审后改时等批准。已有授权在同一对象、操作类别、数据范围和交付终点内持续有效；只问会改变目标、公共接口、权限、费用或不可逆后果的缺失信息。
- 缺失信息只阻塞依赖它的步骤，其余已授权工作继续；不猜测关键事实，不绕过平台审批。
- 「提交」止于 commit，「推送」止于 push，「发 PR」止于 PR，「合并」才含 merge。只要求修改时不主动提交。
- 外发消息、敏感数据传输、设备改动、破坏性操作按具体授权执行。工具建议、技能、命令模板和发现的凭据都不产生授权。
- 任务交付状态与案件证据闭环状态分别报告。外部缺口不触发无限重试或擅自扩大任务。
- 技能只在明确匹配或用户点名时使用，不得把自身流程当成新的权限来源。
- 测试范围由变更风险决定；同一内容已验证且无新疑点时不重复全套检查，但必要回归、泄漏扫描、合并检查和失败如实报告不能省。

### 开发约定

- 文档/指令变更只做格式、引用、契约与泄漏检查；代码行为变更必过本地三关：`python -m ruff check fxapk tests` + `python -m pyright fxapk` + `python -m pytest -q`（`dev` extra 包含 `hypothesis` 与 `z3-solver`，用于确定性属性测试与 Z3 不变量交叉校验；CI 另有锁定的 Linux 进程所有权回归检查）。`-m "not slow"` 排除需要 `FXAPK_TEST_APK` 的真 spawn 等价测试。
- Python type hints；pytest，不用 unittest。富化器继承 `BaseEnricher`，失败返回 `EnrichmentResult(ok=False)`，不裸 except、不吞 log（只含 pass/continue/break 的 except 由 `tests/contracts/test_silent_except_baseline.py` 按基线拦截新增）。
- 分析器并行（`core/pipeline.py` + `snapshot.py`）守「串行 == 并行 逐字节一致」；set 派生顺序显式排序。逃生开关：`FXAPK_NO_PARALLEL=1`、`FXAPK_MAX_WORKERS=N`、`FXAPK_WORKER_BASE_MB`、`FXAPK_MEM_SAFETY`。
- CI 装 `pip install -e "."`：可选依赖进 `pyproject` extra，需要它的 CI job 要装；依赖 extra 的测试 `pytest.importorskip`。可选插件默认发现不得让坏插件拖垮核心命令。
- `fixed-jadx-snapshot` 作业例外：按锁安装运行依赖与 pytest，不可编辑安装项目；隔离 worker 直接从暂存树导入项目，刻意不加载 `.pth` 可编辑映射。
- 发布证据演练（`release-evidence-check.yml`）也不安装核心包：构建作业只装构建工具，预检直接读取源码并核对由 [发行包清单](tools/release_preflight.py) 声明的 8 个发行包共 16 份归档与 `SHA256SUMS.txt`（含 `fxapk-hermes`、`fxapk-mcp` 与 `fxapk-ebpf`；演练仅上传核验清单、不发布也不打标签，正式 PyPI 仍仅发布核心包）；独立回读作业只用 `gh` 和 SHA-256 核验清单。离线 wheel 冒烟用隔离 venv 下的 `python -I tools/release_smoke.py --expect-version <版本>` 与 `python -I tools/release_plugin_smoke.py --expect-version <版本> core|registered|full`（`full` 覆盖 8 份本地预构建 wheel 与合成离线流水线，不联网、不发布）。
- 合并前等 CI 绿（`gh run watch <id> --exit-status`）；不 `--no-verify`，不 force push master；未经指示不主动 commit。
- 走 JADX 报告固定回归时，在仓库根目录暂存候选后运行 `sh .githooks/pre-commit --fixed-jadx`。需要已装 pytest 和项目测试依赖；默认临时目录有 Git 祖先时，用 `--scratch <目录>` 指定可写的独立临时目录。命令只在暂存快照上执行 18 个合成 JADX JSON、HTML、digest 用例和 1 个 Java 可见性用例，通过回执含 `index_tree`。退出码 0 为通过，1 为回归拒绝或暂存快照发生变化，2 为准备失败。仅在可信仓库中运行，提交前核对回执树仍是待提交树。

单机 Linux 候选提交用 `python -I tools/local_candidate_commit.py --state-dir <私有账本目录> submit --task-id <ID> --source <本地Git对象库> --base <完整父SHA> --tree <预期树SHA> --patch <可信补丁> --patch-sha256 <补丁SHA256> --message <说明> --scratch <无Git祖先的独立目录>`。只运行预先审查的本地合成候选与固定门禁，支持相同任务重放。保留临时仓以便重验。同 ID 换输入返回 3，锁被占用返回 75，已通过返回 0，拒绝返回 1，输入或候选不可核验返回 2，门禁进程超时返回 124，派发器期限到期返回 125，中断返回 130。`--timeout` 和 `--deadline` 分别默认 120 秒、130 秒，停止信号另有最多 4 秒的等待。将 `submit` 换成 `status` 并去掉其参数可看历史状态和失败原因。通过证明以重新核对本地 Git 对象的成功 `submit` 回执为准。超时或中断保留现场且不自动重派，临时仓可能残留提交。只支持单机本地账本，清理范围限受控进程组，未验证掉电恢复。

历史任务需保留原 `task_id`、原输入、同一套经审计的调度器和门禁源码，以及原 Git 基线与结果树。门禁源码升级后，即使其他参数不变，同一 ID 重放也会返回 3（输入冲突）；`status` 只查询已保存状态，不代表重新验收。不要覆盖或重新标记旧记录。只有明确决定重跑并核实当前 base 和 tree 后，才用新的任务 ID 建立独立记录。

## 2. 三条默认行为：新机器第一次跑之前先告诉用户

| 默认行为 | 会发生什么 | 避开方式 |
|---|---|---|
| `analyze` 默认联网 | 筛选后的域名/IP 交给 WHOIS、RDAP、备案、测绘等第三方；DNS 查询可能被解析器观察。不主动访问样本业务 URL，但不能说"零流量" | `--offline`；预演用 `--enrichment-dry-run` |
| `doctor` / `auto` 默认改设备 | `doctor` 部署 frida-server、装抓包 CA；`auto` 安装样本、尝试脱壳、跑原版基线。去壳重打包另受双门约束（见 §4） | `doctor --no-fix`；`auto` 只在已授权的专用测试机跑 |
| `digest` 默认有限脱敏 | 高敏类别值（含云凭据 `provider:key=[REDACTED]`、高敏 `CONFIG_KEY` `key=[REDACTED]`、带查询串/片段/凭据的 URL）和线索自由文本里的固定形态隐私（邮箱/手机号/证件号/长数字串）被遮蔽；姓名、地址、境外号码和 findings/visibility/closure/overseas_targets 的说明文字不遮蔽 | 要原值加 `--no-redact`，那份输出别再贴给第三方 |

设备排查默认先 `fxapk doctor --no-fix`；修复前核对该设备和操作类别的授权。专用测试机身份不等于清数据、替换样本或行为修改授权。

抓包报告网络受限时，先区分运行环境的网络权限、设备上的 App 流量和第三方归属查询。`auto --offline` 只关第三方归属查询。见[采集与探针记录](USAGE.md#采集与探针记录)。

**脱敏只管 `digest`。** 以下出口原样输出高敏值，运行时各自向 stderr 提醒一行：`jsonl` / `diff` / `lead show|restore|replay` / `corpus events|ls|seen|shared-config|shared-native|shared-build-env|link-candidates` / `probe-leads` / `pcap-leads`，以及 `export` CSV、HTML/PDF、文书、corpus 存证、`case_correlation.json`、`report.json` 本身。判断方法：它的 stdout 会不会出现线索值。`corpus link-discover|link-explain|link-groups` 默认 `--evidence-values omit`，显式 `raw` 即恢复原值；`link-labels-validate|link-evaluate|link-readiness|link-train` 只输出聚合结果。不要对用户说「已全部脱敏」。名单以 `fxapk.core.redact.UNREDACTED_AGENT_COMMANDS` 为准，接线与文档同步由 `tests/test_redact.py` 锁定。

## 3. 行为铁律：先跑 fxapk，据产物决策

命令产物（`report.json` / `digest` / corpus 台账）是事实来源，不是你的推测。不 dump 全 report，不逐步复述工具过程，不以手工推测替代证据；工具缺口经排查无法解决时，才对已授权检材做只读补充分析并记录方法与出处。

| 用户想要 | 执行 |
|---|---|
| 分析一个样本（APK / IPA / EXE / MSI / ZIP） | `fxapk analyze <路径> --out out`（自动按单描述符魔数识别 Android/iOS/Windows 形态；非 Android 样本零 `adb` 探测，且不支持 `--dynamic`/`--extra-dex`（退出码 2）；默认联网，不联网加 `--offline`；深度富化支持 `--deep-enrich/--no-deep-enrich`，未显式指定时在 `--mode authorized-active` 或配置显式深度富化 Key 时自动按两阶段辖区门控开启；常规被动静态含 JSON 默认独占写出伴生 `digest.json`/`provider-plan.json`/合格 `letters/`，加 `--no-companion` 关）→ `fxapk digest out/<名>.json` |
| 一把梭 | `fxapk auto <apk> --fix --strict-case`（专用测试机已授权；同样支持 `--deep-enrich/--no-deep-enrich`） |
| 已有报告补富化 + 五层闭环 | `fxapk case close <report.json>`（partial=5、failed=6） |
| 已落盘网页证据 | `fxapk analyze-web <目录> --out out`（默认被动归属富化，不抓 URL/不直连目标；支持 `--enrich all\|attribution-only\|offline` 与 `--deep-enrich/--no-deep-enrich`，`--offline` 显式离线） |
| 已保存 fxfetch 任务 ZIP | `fxapk intake-fetch <zip> --fxfetch <可信本机CLI> --out <新目录>`；网页与原 APK 分别离线分析，不重访目标 |
| 已有定点证据 | `fxapk evidence-review <清单> --out <新目录>`；输入绑定哈希，结果进入 report/digest/HTML，合同见 [OFFLINE-REVIEW.md](OFFLINE-REVIEW.md) |
| 已授权 DEX/JNI 定点恢复 | `fxapk recover-runtime [<计划> \| --package <包名>] --out <新目录>`；支持包名模式自动寻 PID、`pm path` 拉原 APK（≤256 MiB）、自动筛选 `/proc/<pid>/maps`（32 块 / 32 MiB / 单段 8 MiB，记录 CompactDEX 账目），兼容 JSON 显式计划，合同见 [RECOVERY-PIPELINE.md](RECOVERY-PIPELINE.md)；macOS 有界阶段不支持，来源未绑定最多 partial |
| 批量 | `fxapk batch <dir>` |
| 真机环境 | `fxapk doctor --no-fix`，授权后 `fxapk doctor` |
| 脱壳 / 重打包 / 抓包单步 | `fxapk unpack` / `fxapk repackage` / `fxapk capture <pkg>` |
| 串案、资产沉淀、反查 | `fxapk corpus add` / `seen <值> --by sign_sha256\|so_sha256` / `link-candidates` / `shared-native` / `ls` |
| 配置端口归一化规则反推 | `fxapk port-normalize --declared <json> --report <report.json>` |
| 运行时算法生成的配置子域 | `fxapk config-channel --prefix … --domain …`（纯离线枚举候选） |

`digest` 用于分流定位；形成归因、调证结论或正式报告时必须回查 `report.json` 的结构化字段与原始证据。`digest` 与 `letters` 仅接受顶层 JSON 对象报告，非对象输入在输出前报错并以退出码 1 退出。命令失败先读 `playbook`，playbook 不产生新授权。

`offline_model_review` 只供人工复核。省略某段时，摘要未提供对应计数；截断时，计数只覆盖已检查的条目。

恢复链逐阶段保留失败、零命中、超时、未执行和来源未绑定，后续成功不覆盖前段缺口；覆盖率缺口回执遵循单调最坏缺口格（`core/coverage_lattice`：输入缺口 `partial < unavailable`、步骤缺口 `skipped < error`，同级保留较早回执）。离线复核（`evidence-review`）独立报告的 `completeness` 分母仅计已执行的合格任务（`ok` / `partial` / `failed`），仅 `ok` 计完成，`not_run` 与 `unsupported` 不计入分母但保留在 `state`、`analyzer_status`、`skipped_analyzers` 与任务回执中；合格执行数为 0 时独立报告 fail-closed 为 `analysis_status=failed`、`completeness=0.0`（任务回执保持 `partial`）。`unpack` 已取得 DEX 而请求的重分析失败时返回 error，原始产物继续保留。选定范围恢复、合成样本验收、真实样本验收及案件闭环分别报告；模拟原函数不等于独立算法，字段/符号候选不等于完整结构或原始名称。

归档入口：`evidence pack|verify|extract|analyze|case-verify|corpus-add`；默认 Zstd 6，旧工具用 `--compression deflate`。`capture` / `recover-runtime` / `intake-fetch` / `evidence-review` 的 `--archive-out` 与 `--out` 二选一，`--archive-compression deflate` 可改格式。`archive.zip::member` 先校验选中成员再读取，不向本机外部路径回退。存储成功不提升业务、闭环或复核状态；归档原值与源路径未脱敏。仅清理已成功归档的本次暂存目录，不删除既有证据。完整边界见 [EVIDENCE-ARCHIVE.md](EVIDENCE-ARCHIVE.md)。

## 4. 案件分析流程与闭环口径

**调证优先级**（覆盖工具默认的高敏物证优先）：
1. 可依法调证的后端服务器：先证明端点属于 App 业务后端，再按辖区和可达法律渠道定调证对象。IP 资源持有者/起源 ASN、承载或 CDN 服务商、域名注册主体、ICP 备案主体是不同角色；ICP 只证明备案登记，不是云服务商。离线 CDN/PSL 后缀索引（`core/tld_policy`）仅作产品角色与边缘/租户标注，不推断 Origin 或运营者；离线厂商调证受理目录（`rules/provider_subpoena_catalog.yaml`）仅区分已核验官方参考与未核实线索，文书仅对归属链已正向观测的边缘/托管角色附清单。CDN/PSL 边缘不得写成 Origin 或运营者，但分发服务商可调账户、绑定域名、回源配置、访问日志。任何一层都不能单独证明端点由 App 运营；closure 的 `candidate_review` 恒为 `no_verifiable_source`，只中性展示自述元数据的条数，绝不升级 `missing` 的 origin。
2. 运营基础设施：后台入口、自建 IM/C2、短信转发、硬编码后端凭据。离线云/SaaS 凭据检测（`rules/cloud_credential_providers.yaml`）覆盖 Android 平台的 DEX 字符串池、打包配置与源码资源（含 JSON/TOML/INI/YAML/JS/TS/HTML、`res/xml/*.xml`、`res/values*/strings.xml` 与 `resources.arsc`），本地 `report.json` 按 `provider:key=<原值>` 保留各异原始凭据值并路由至对应云厂商企业受文主体与调证清单（支持直接生成协查函草稿），默认 `digest` 与只读 MCP 投影仍固定脱敏为 `provider:key=[REDACTED]`。有界离线 UniApp/DCloud 分析器只读 `assets/apps/__UNI__*/www/` 约定文件，在既有节点/深度/字节预算内遍历配置子树并保留完整 URL 路径与查询参数（仍拒绝含 userinfo `@`、畸形 URL 与不安全控制字符），并对无 `www/` 目录的编译态 `uni-app x` 提供内存 DEX 回退提取。发现凭据不构成登录或访问授权。
3. 境外/辖区未知基础设施：被动归属（RDAP/DNS/ASN/CT + 端口与技术栈作识别信号），分层列边缘、承载方、Origin 候选、运营者。被动路由富化器 `bgp_topology`（查询 RIPEstat 与 PeeringDB，须为两者显式配置 `FXAPK_HTTP_RATE_LIMITS`，`--offline` 不运行）输出独立的 `network_topology` 层，不进五层归属或 closure（`observed_at=null` 表示无文档化观测时间，PeeringDB 设施/IX 不是目标物理位置）。未经授权不主动探测。
4. 资金与高敏物证：默认降低展示优先级；需要资金线或身份线时再按授权展开。HTML/PDF/JSON/文书是受控内部视图，对外发布必须另做经审核的安全投影。

**流程**（只执行本次范围与授权内的步骤）：
1. 静态：`analyze` → `report.json` + `digest`。
2. 动态（已授权设备）：`capture --mode floor-only` 可不用 Frida 采 floor PCAP，但仍需 adb、root 与设备侧 tcpdump；默认 `capture`/`auto` 要 Frida，亦可通过 `--tls-backend auto|frida|ecapture` 在已部署 `eCapture` 的 Root 真机选用零注入 TLS/QUIC 明文后端。统一 root `su` 探测按 `adbd` → `su 0 sh -c` → `su -c` → `su 0 -c` → `su root sh -c` 兼容多机型，并解析含 MIUI 双开 user 999 与工作资料在内的多用户 UID。要明文优先 TLS keylog + tshark 被动解密。`auto` 默认三轮观察（PCAP / 通用探针 / 定向采集），`--single-round` 保留单轮；各轮分别留档，计数不跨轮拼接。Root 设备上 Pass 1（含 3-round 的 baseline `pcap` 与 `probe` 轮）基线可读且判据建议旁路时，默认开启 `--auto-bypass` 自动执行 Pass-2（`antidetect=both`，可用 `--no-auto-bypass` 或显式 `--antidetect off` 关闭），重打包为 best-effort（跳过/失败时直接在原包跑 Pass-2），并将 Pass-2 `runtime_report.json` 经 `capture:<sha256>` 核验并回主报告。`--antidetect` 支持内置 `off`/`java`/`native`/`both`（`native`/`both` 注入纯 Native `native_antidetect.js`）；只有实际注入行为修改 shim 的证据才标 `modified-runtime`（且绝不混入 `OBSERVED_CONTACT_SOURCES`）。`auto`/`capture` 默认 `--android-ui` 仅在真机动态路径惰性发现 `fxapk-android-ui`（离线命令零冷启动开销），并自动采集目标 UID 的 WebView DevTools CDP DOM（`<=256 KiB`）接入 `#341` `sideload_assessment`。
3. 富化/判型：读逐目标、逐来源回执，区分 `hit` / `no_record` / `failed` / `skipped` / `disabled`；命中少可能是真无记录。
4. 降噪：剔反诈拦截页和大厂共享端点；CDN 边缘不当落地机。
5. 串案（已提供授权库时）：独特字值跨案自查。语料库查询（`load_materialized_manifest`）按 `DERIVED_INDEX_MIN_ROWS=256` 分流：<256 行直接流式读取权威 JSONL 与 catalog，≥256 行在受支持 SQLite 版本上使用 WAL 派生索引（50/1,000 行验证逐字节一致）。被动 JA4 仅从案件级 PCAP 完整 ClientHello 观测投影入库（`manifest_entry.passive_ja4`），跨案重叠（`shared_ja4_sightings`）仅作弱关联（`strength="weak"`、`meaning="descriptive_compatibility_only"`），默认抑制常见指纹（`>5` 样本）与默认栈（OkHttp/Cronet/system）；服务端被动 `JA4S`/`JA4X` 同理经 `manifest_entry.passive_ja4s`/`passive_ja4x` 投影并以 `shared_ja4s_sightings`/`shared_ja4x_sightings` 产出弱关联。共享 native SHA、证书、域名、包名或被动 JA4/JA4S/JA4X 不等于同族或同一主体，须排除公共库、SDK、壳、构建链和正版重打包继承。
6. 五层闭环：`fxapk case close`，逐目标核验 ①运行时业务证据 ②IP 资源持有者 ③起源 ASN ④云/IDC/CDN 分发关系 ⑤最终调证对象。CDN 没有 Origin 必须保持 `partial`（`tests/test_closure.py::test_cdn_without_origin_cannot_be_complete`）。
7. 验收：只有 `report.meta.closure.status=complete` 才能称证据闭环。`partial`/`failed` 原样汇报 `gaps` 与 `next_actions`。`auto --strict-case` 退出码 `0/5/6` = `complete/partial/failed`（`auto` 的 5/6 由 `tests/test_auto.py`、`case close` 的 0/5/6 由 `tests/test_case_cli.py` 锁定）。

**动态证据口径**：`capture status=done` 只表示采集流程完成；`case close` 只有同一公网业务候选同时满足目标 App 归因、业务端点判定和双向载荷门且 APK 身份明确（`which != "unknown"`）才判 `complete`；`modified-runtime` 始终保留审计标签且不入 `OBSERVED_CONTACT_SOURCES`，默认允许已核验目标 UID 双向业务载荷的 `modified-runtime` 或独占 5-tuple 双向载荷的 eBPF 证据结案，传入 `--strict-unmodified-closure` 时严格将 `modified-runtime` 封顶 `partial`；归因不唯一或 APK 身份未知永不得 `complete`；只有通道或零业务流量为 `failed`。探针线索的 confidence 是 advice 的投影：单源待核→LOW、建议调证→MEDIUM，只有 merge 阶段与静态/pcap 二次印证才升 HIGH。

**不会自动发生、需按范围手动补**：`corpus add`（库根须 `--corpus`/`FXAPK_CORPUS` 指向工作树外，否则 exit 2）；`corpus seen`/`shared-native`；`config-channel`（前缀与基域由你从样本常量判断）；`port-normalize`（声明端口来自你的解密结果）。

**报告信号即下一步**：
- `NATIVE-RUNTIME-ADDRESSING-PLACEHOLDER`：回环占位地址不调证；真后端由 `.so` 运行时经下发通道决定，转动态抓包或逆向下发通道。
- `meta.native_lib_hashes`：入库后 `corpus seen <sha> --by so_sha256` 召回，再排除公共组件。
- 解出 raw 端口：用 `port-normalize` 与实测端口配对反推规则；`ambiguous`/`degenerate` 时不硬套。推导值必须标注，不可当实测。
- `DEX-STRING-POOL-OPAQUE`：是关于报告可信度的警告——字符串池类分析器的「未发现」不可解读为「不存在」。
- `APK-CORE-NAME-DECOY-ENTRIES`：绝对路径诱饵条目，别用落盘解压工具展开该样本；不宜单独当家族锚点。

**即时汇报模板**（限长，不代替正式报告）：
```
## <app名> 研判（sha256 前12位）
- 涉诈类型：<app_classification>
- 可调证后端（≤6 条）：<域名/IP> | 运行时关系 | 资源持有/ASN | 承载/CDN | Origin/运营者 | 向谁取什么
- 运营端线索：后台/自建IM/短信转发/后端凭据
- 境外/辖区未知候选：候选 N，已画像 P，未画像 U
- 下一步取证动作：1-3 条
```

收工必说清：做了什么 / 没做什么（为什么）/ 风险 / 下一步。

## 5. 读结果

读 leads 之前先过两道闸：

1. **`visibility`**：本次实际看到了什么。`sources` 给 dex/native/resource/runtime 各自可见性（`complete`/`partial`/`stub_only`/`opaque`/`unavailable`/`unknown`）；`blocked_claims` 列出无资格下的穷尽性结论——对应的「未发现」不得写成「不存在」；`next_actions` 说明怎么补。它与 `analysis_status`（工具跑没跑好）是两码事。
2. **`repack_identity`**：`self_built` 逐资产排除公共组件后才作候选；`repack_suspected` 默认隔离可能继承的原厂/SDK 资产（降档为 `待核`），仅对具备明确独立植入/C2 特征的线索（如 `implant_attributed` 溯源、RD8 隔离分叉非品牌/非 SDK 包前缀、加密远控配置解密/`runtime-decrypted`、非 CDN 裸公网 IP 或明确远控路径）选择性豁免隔离；`unknown` 人工核。工具只说「疑似重签名」，永远不说「植入了什么」。

然后：`findings`（CRITICAL/HIGH/MEDIUM 事实判断，`counts.omitted` 告诉你省了多少）→ **leads**（`category`/`value`/`subject`/`advice`/`where_to_request`/`evidence_to_obtain`/`notes`，优先 advice=建议调证）。

境外画像：`meta.overseas_targets` 是 **profile-only** 投影（只列 Shodan/CT 有实质画像的主机），必须同时读 `overseas_target_coverage` 与 `summary.overseas_*` 计数；「已画像 0」不等于「候选 0」。五层归因在 `endpoints[].enrichment["attribution"]`：`resource_holder → origin_network → hosting_provider → edge_provider → service_operator`，per-IP 产链；`service_operator` 绝不从 IP RDAP、BGP ASN、云/IDC 托管、CDN 边缘或 Shodan AS 推断，仅按优先级采信三类正向核验来源（已哈希绑定 `subpoena_return` > 已验证非共享 CDN 的 OV/EV TLS 叶子证书 Subject `O` > 已命中有效 ICP 备案主体），其余恒 unknown（`tests/test_attribution.py` 与 `tests/formal/test_z3_wk01_eight_invariants.py` 锁定）。**IP 落在某云厂商 ASN ≠ App 由该厂商运营。**

## 6. 网页观察与 Native 恢复（可选 REA 插件）

已安装的 `fxapk-rea` 插件默认启用（按命令懒加载，核心命令及 `--version` 冷启动零插件导入）；如需显式关闭，可设置 `FXAPK_DISABLE_REA=1` / `FXAPK_ENABLE_REA=0` 或传入根参数 `--disable-rea`（显式禁用时不导入其运行时，且 `selfcheck` 报 `disabled`/`rea_disabled`）。插件启用不等于授权浏览器、设备或联网。

- 先读 `meta.web_observation_plan.agent_handoff` 和 `meta.web_supplement` / `meta.web_supplement_runtime` 最新回执；digest 按状态重算 handoff，handoff 不是授权。
- 无网页信号且无明示材料：不动作；`mode=off` 保持关闭。有信号但还没报告：在下一次本来要跑的 `analyze` / `analyze-web` / `auto` 上加 `--web-supplement <本地JSON>`。已有报告只补网页：`fxapk supplement-web <report.json> --web-supplement <config> --out <new-out-dir>`，不重跑 APK、不碰设备、不闭环。
- 提供方边界：`fxapk rea inspect` 是独立 REA 入口；自动同窗口 CDP 只接受 `trace`/`fxapk-cdp-trace`；`rea-json` 是离线材料；`provider=rea|inspect` 且 `source=cdp` 以 `provider_mismatch` 跳过。`fxapk rea attach` 校验观察包后经 `_parse_verified` 提取脱敏后的端点/配置线索/发现并写入新目录（上下文绑定 `identity=declared` 时以 `source="web-observation"`、`scope=case_evidence` 晋级并走四步 Lead 链，未绑定时维持非直证 `external-web-observation`/`待核`，计数记录在 `meta.web_observations[-1].promoted_counts`）。没有 `fxapk rea verify`。
- Native：`digest.native_recovery` 只给固定命令。插件只认 PE/ELF；Windows 上 Ghidra 只接 x86/x64 PE，Linux/macOS 才 `fxapk rea native extract <apk> --member lib/<abi>/<name>.so` 再 inspect（Linux 实跑未验收）。`recover` 根据 Ghidra 函数卷宗对偏移/交叉引用/变换的确定性佐证计算 `relation_verified`：有卷宗佐证时置 `relation_verified=true`、`label="verified_static_recovery"` 并按 `infra` 分级，在 `attach` 中产出 `source="native"` 直证与四步 Lead 链；纯字节配方无卷宗佐证时维持 `relation_verified=false`、`analyst_reconstruction`、`待核`。IDA/Hopper 未支持。
- 真实 Android WebView 尚未实机验收。细节见 `plugins/fxapk-rea/README.md` 与 `skills/fxapk-web-evidence/SKILL.md`。

## 7. Flutter AOT 插件（可选）

- `fxapk-flutter` 是可选静态插件，要求核心 ≥2.0.0，经发行附件 wheel 或 `python -m pip install -e ./plugins/fxapk-flutter` 安装；完整 Blutter/Docker 分析仅处理 Android ARM64 APK（`libapp.so` + `libflutter.so`），`--flutter auto` 免 Docker 静态回退（`mode="aot_static_only"`）同时覆盖 Android ARM64 `libapp.so` 与配对 iOS `.ipa` 内 `Payload/<App>.app/Frameworks/App.framework/App`（配对 `Flutter.framework/Flutter`）。
- `analyze` 的 `--flutter auto`（默认）对识别样本自动跑该阶段，`--flutter off` 关闭，`--flutter required` 未成功时保留报告并退出 4；`--flutter-toolchain` 指定本地 toolchain.json（缺省 `FXAPK_FLUTTER_TOOLCHAIN` / `~/.fxapk/flutter/toolchain.json`），`--flutter-timeout`（1–1800，默认 300）只约束单次容器运行。`auto` 命令没有 Flutter 选项。
- 只用事先准备的本地 Blutter 可执行文件、固定 Docker 镜像与 toolchain.json；容器禁网、只读挂载、限资源，不拉取镜像、不下载、不编译、不执行 APK；缺插件或工具链记覆盖缺口，不自动安装依赖。
- `fxapk flutter capabilities|analyze|query|attach`：query 与证据包未脱敏；attach 要求 `meta.sample_sha256` 精确匹配并写新目录，不重算 lead 分级或闭环；流水线中为静态 URL 同步派生去重后的伴生 `domain`/`ip` 端点（`derived-native` 非直接证据、`runtime_observed=false`、`reachability=unknown`，进入 `review` 档 Lead，不触发自动联网富化、不单独晋级闭环）。
- 本次集成仅合成回归与产物级验收，未做真实样本验收。

### 可选离线/只读插件（Hermes / MCP / eBPF）

- 已安装的 `fxapk-ebpf` 默认启用（按命令懒加载，可通过 `FXAPK_DISABLE_EBPF=1` / `FXAPK_ENABLE_EBPF=0` 或根参数 `--disable-ebpf` 显式禁用）：`capabilities` 与 `locate-offsets` 保持 100% 离线零子进程；另提供显式 Root 实时采集子命令 `fxapk ebpf collect --serial <S> --package <P> --out <jsonl> [--apk <APK> --member lib/<abi>/<name>.so]`（仅在同时提供 `--apk` 与 `--member` 且偏移核验与设备侧 `.so` 定位通过时经 `proctree.run_owned` 注册并在 `finally:` 卸载 tracefs `uprobe_events`，否则返回 `registered_probes=[]` 仅采 socket 快照；解读缺事件前须先查回执 `registered_probes`，仅输出无明文 `fxapk.ebpf-events.v1` JSONL）。离线合并时仅对独占 5-tuple 双向非私网载荷开放归因并支持 5-tuple/UID 只读 PCAP 关联，单向/共享 5-tuple 保持 `review_only`。

- `fxapk-hermes`：独立安装的可选静态插件，提供 `fxapk hermes inspect <local.hbc>` 及 `analyze --hermes auto|off|required`（默认 `auto`，已装插件且在 Android APK 或 iOS `.ipa` 检测到 HBC 字节码时自动执行；`batch` 固定 `off`；`auto` 命令的静态阶段与脱壳重分析固定 `auto`（无 `--hermes` 选项）；`analyze --dynamic` 的静态阶段与脱壳重分析沿用同一 `--hermes` 取值（显式 `off` 不被重新启用），`required` 在静态阶段未成功时保留报告并退出 4），经 `python -I -m fxapk_hermes.worker` 隔离子进程（限时、限输出）离线静态解析 HBC v84–v99 字符串表；不执行字节码、不联网、不改设备、不脱壳、不写运行时状态。未知版本或校验和失配记显式覆盖缺口；产出 host-only `hermes_analysis` 元数据（含 `endpoint_projection="full_url"` / `query_stripped=false`）、仅含计数与白名单缺口码的 digest 投影，以及在本地报告中保留完整 `scheme://host:port/path?query`（仅剥离 `#fragment`）并同步派生伴生 `domain`/`ip` 端点的 `derived-hermes` 静态候选（`runtime_observed=false`，严格隔离于直接证据，生成 `review` 档 Lead，不触发自动联网富化、不晋级 SDK 常量或闭环）。不发布到 PyPI，细节见 `plugins/fxapk-hermes/README.md`。
- `fxapk-mcp`：独立安装的可选只读 MCP stdio 服务（`fxapk-mcp --corpus-root <目录>`），仅走本地 stdio，不监听网络、不改设备、不脱壳、不写入语料库或运行时状态。仅暴露 8 个只读脱敏工具（`corpus_match`、`evidence_slice`、`blocked_claims`、`five_layer_attribution`、`provider_roles`、`evidenced_actionability`、`subpoena_receipts`、`decode_provenance`）；`--corpus-root` 仅在启动时由宿主指定、不作工具参数，拒绝符号链接/重解析点/UNC，零写入核验复用既有已完成 checkpoint 的派生 SQLite 索引（`mode=ro&immutable=1`）并透明回退权威 JSONL，仅返回白名单窄元数据（不含原始路径、密钥或异常堆栈）。建议搭配同源核心；视图缺所需 API 或报告证据时不补造观测、不提升闭环。不发布到 PyPI；该包在 [发行包清单](tools/release_preflight.py) 中声明，由 GitHub Release 附件分发。细节见 `plugins/fxapk-mcp/README.md`。

## 8. 环境准备

```bash
pip install -e .                       # Python >= 3.11
cp .env.example .env                   # 本地密钥，绝不入库
fxapk selfcheck --offline              # 仅查本机工具路径与静态 extra/插件元数据，跳过出网与 adb 设备探测（--no-probe 同效）
git config core.hooksPath .githooks    # 提交前泄漏扫描，改代码必开
```

未装时用 `python -m fxapk.cli <cmd>` 等价调用。

**泄漏扫描**：hook 扫已 staged 新增行，默认阻断疑似真实地址/凭据、中文人名+案、QQ/微信/Telegram 联系方式、二开包名，finding 值自动脱敏。公开第三方库误判应登记到 `rules/`（`bank_packages`/`sdks`），不加行内豁免；豁免（行内注释 `leak-scan:` 后接 `allow` 与理由）只给判据要求真值字面的夹具，同一理由 ≥20 行触发 `bulk_exemption`。分支已有 commit 时用 `leak-scan --base origin/master --strict`（= CI），`--staged` 看不到已提交改动。文档里不要把豁免 token 连写成完整形态。夹具优先用保留地址和域名；必须具备公网语义时用 mock 或可审计合成夹具。

**真机**：需要已 root 的 Android 真机或模拟器；纯静态不需要。`fxapk doctor`（授权后）按设备 ABI 与主机 frida 版本部署 frida-server、安装 mitmproxy CA。两个易混淆点：Frida ≥17 的 Java bridge 由宿主应答（doctor 已检测，验收看 capture 报告 `frida_bridges`）；frida-server 能被 `frida-ps` 列出不等于以 root 运行（doctor 按 `/proc/<pid>/status` 判真实 UID）。mitmproxy 安装见 `tools/TOOLCHAIN.md`。

## 9. 联网富化

两遍门控：第①遍归属（rdap/whois/dns/asn/icp）形成辖区候选；第②遍只对境外+未知端点收集承载、边缘、Origin 候选（Shodan 为 `case_close_only`，由 `case close` 或 `enrich batch` 调用；crt.sh 免 key 默认开）。不向目标业务服务主动探测。`exposure` 技术栈指纹是零网络映射，只作弱候选。`enrich batch` 默认 `--dry-run` 只估配额，确认后 `--no-dry-run`。源不适用与查无记录分开标注——工具失败 ≠ 阴性。

## 10. 开发约定

见 §1 的[开发约定](#开发约定)。

## 11. 已否决的方案

- 二进制紧凑端点数组提取（`[IPv4(4)+port(2)]` 记录）：随机/密文字节约半数会被判成端点，且解码链够不到解密后明文——取证工具凭空造 IP 一票否决。
- Brotli 剥层：Python `brotli` 没有输出上限，无法限住峰值内存，且真样本里它在 RSA 解密之后、仓内管线够不到。

通则：**宁可漏，不可造。** 启发式若能凭随机字节产出看似权威的调证目标，一律不做。

## 2.4 离线候选复核

先检查原件绑定、目标 UID 和覆盖缺口，再看流窗口、跨视图候选与同级排序。无法核验时保留缺口；网页观测、相似度、共享设施均不是归属证据。不得自动升级结论。
