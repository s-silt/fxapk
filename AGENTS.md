# AGENTS.md — fxapk 操作指南（给 AI agent）

fxapk 是跨平台（Android/iOS/Windows）调证取证分析 CLI：按能力门控做证据采集与被动基础设施归属，产出**仍需过证据门的线索（leads）**。

- 案件分析由一个 agent 在本次授权范围内独立完成并自检；资料要么在仓库内、要么由用户提供，不依赖隐含的仓库外资料。
- 不打包 exe/GUI。密钥放项目根 `.env`（已 gitignore）。

本文件只放行为规则和入口，不超过 16,384 字节（超出会被截断）。背景与安装见 `README.md`；命令参数、限额与插件细节用到时再读 `USAGE.md`、`ARCHITECTURE.md`、`SECURITY_MODEL.md`、`INVARIANTS.md`、`COMPANION-TOOLS.md` 与 `plugins/*/README.md`。新增功能说明写进这些文档，开发流程细节写进 [DEVELOPMENT.md](DEVELOPMENT.md)，本文件只在行为规则变化时修改。

## 0. 通则与已否决的方案

通则：**宁可漏，不可造。** 启发式若能凭随机字节产出看似权威的调证目标，一律不做。不得借此丢弃独立有效的线索。

离线候选复核：先检查原件绑定、目标 UID 和覆盖缺口，再看流窗口、跨视图候选与同级排序。无法核验时保留缺口；网页观测、相似度、共享设施均不是归属证据。不得自动升级结论。

已否决的方案：

- 二进制紧凑端点数组提取（`[IPv4(4)+port(2)]` 记录）：随机/密文字节约半数会被判成端点，且解码链够不到解密后明文——取证工具凭空造 IP 一票否决。
- Brotli 剥层：Python `brotli` 没有输出上限，无法限住峰值内存，且真样本里它在 RSA 解密之后、仓内管线够不到。

## Code Review Rules

开发、验收及每轮审查（含 GitHub Codex Review 与复审）须先读并按职责遵循 [REVIEW.md](REVIEW.md)。

## 1. 执行、授权与完成边界

- 在已授权范围内执行到指定交付点。先审后改的要求、平台审批和外发消息、敏感数据传输、设备改动、破坏性操作的具体授权仍有效。工具、技能和凭据不扩大权限。
- 提交、推送、发 PR、合并分别以用户要求为限。缺少信息时继续不受影响的工作。
- 区分任务交付与案件证据闭环。如实报告失败和缺口，复用仍适用的验证结果，保留必要回归、泄漏扫描与合并检查。

### 开发约定

- 逐轮对照原目标核查累计变化。未经用户明确批准，不得缩减功能或降低验收标准。
- 文档/指令变更只做格式、引用、契约与泄漏检查；代码行为变更必过本地三关：`python -m ruff check fxapk tests` + `python -m pyright fxapk` + `python -m pytest -q`。
- Python type hints；pytest，不用 unittest；不裸 except、不吞 log。
- 分析器并行守「串行 == 并行 逐字节一致」。
- 合并前等 CI 绿；不 `--no-verify`，不 force push master；未经指示不主动 commit。
- 其余见 [DEVELOPMENT.md](DEVELOPMENT.md)：环境准备、CI、JADX 固定回归、候选提交、泄漏扫描，及核对 8 个发行包共 16 份归档与 `SHA256SUMS.txt` 的发布证据演练。

## 2. 三条默认行为：新机器第一次跑之前先告诉用户

| 默认行为 | 会发生什么 | 避开方式 |
|---|---|---|
| `analyze` 默认联网 | 筛选后的域名/IP 交给 WHOIS、RDAP、备案、测绘等第三方；DNS 查询可能被解析器观察。不主动访问样本业务 URL，但不能说"零流量" | `--offline`；预演用 `--enrichment-dry-run` |
| `doctor` / `auto` 默认改设备 | `doctor` 部署 frida-server、装抓包 CA；`auto` 安装样本、尝试脱壳、跑原版基线。去壳重打包另受双门约束（见 §4） | `doctor --no-fix`；`auto` 只在已授权的专用测试机跑 |
| `digest` 默认有限脱敏 | 高敏类别值（含云凭据 `provider:key=[REDACTED]`、高敏 `CONFIG_KEY` `key=[REDACTED]`、带查询串/片段/矩阵参数/凭据的 URL）被遮蔽；线索自由文本、findings 标题与 visibility/closure/overseas_targets/control_chains 投影里的 URL 和固定形态隐私（邮箱/手机号/证件号/长数字串）也被遮蔽（id/status/哈希等标识字段只含常规字符且无 Telegram token 时原样，含手机号/证件号/卡号形态数字段或 OTP 键值的除外，合法哈希整串原样）；姓名、地址、境外号码等无固定形态内容不遮蔽 | 要原值加 `--no-redact`，那份输出别再贴给第三方 |

设备排查默认先 `fxapk doctor --no-fix`；修复前核对该设备和操作类别的授权。专用测试机身份不等于清数据、替换样本或行为修改授权。

抓包报告网络受限时，先区分运行环境的网络权限、设备上的 App 流量和第三方归属查询。`auto --offline` 只关第三方归属查询。见[采集与探针记录](USAGE.md#采集与探针记录)。

**脱敏只管 `digest`。** 以下出口原样输出高敏值，运行时各自向 stderr 提醒一行：`jsonl` / `diff` / `lead show|restore|replay` / `corpus events|ls|seen|shared-config|shared-native|shared-build-env|link-candidates` / `probe-leads` / `pcap-leads`，以及 `export` CSV、HTML/PDF、文书、corpus 存证、`case_correlation.json`、`report.json` 本身。判断方法：它的 stdout 会不会出现线索值。`corpus link-discover|link-explain|link-groups` 默认 `--evidence-values omit`，显式 `raw` 即恢复原值；`link-labels-validate|link-evaluate|link-readiness|link-train` 只输出聚合结果。不要对用户说「已全部脱敏」。名单以 `fxapk.core.redact.UNREDACTED_AGENT_COMMANDS` 为准，接线与文档同步由 `tests/test_redact.py` 锁定。

## 3. 行为铁律：先跑 fxapk，据产物决策

命令产物（`report.json` / `digest` / corpus 台账）是事实来源，不是你的推测。不 dump 全 report，不逐步复述工具过程，不以手工推测替代证据；工具缺口经排查无法解决时，才对已授权检材做只读补充分析并记录方法与出处。

| 用户想要 | 执行 |
|---|---|
| 分析一个样本（APK / IPA / EXE / MSI / ZIP） | `fxapk analyze <路径> --out out` → `fxapk digest out/<名>.json`（不联网加 `--offline`） |
| 一把梭 | `fxapk auto <apk> --fix --strict-case`（专用测试机已授权） |
| 已有报告补富化 + 五层闭环 | `fxapk case close <report.json>`（可加 `--incident-at <时点>`） |
| 已落盘网页证据 | `fxapk analyze-web <目录> --out out`（默认被动归属富化，不抓 URL/不直连目标） |
| 已保存 fxfetch ZIP/定点证据/已授权 DEX·JNI 恢复 | `fxapk intake-fetch`/`evidence-review`/`recover-runtime`（来源未绑定最多 partial）；合同见 `OFFLINE-REVIEW.md`、`RECOVERY-PIPELINE.md` |
| 批量；脱壳/重打包/抓包单步 | `fxapk batch <dir>`；`fxapk unpack`/`repackage`/`capture <pkg>` |

`digest` 用于分流定位；形成归因、调证结论或正式报告时必须回查 `report.json` 的结构化字段与原始证据。命令失败先读 `playbook`，playbook 不产生新授权。

`offline_model_review` 只供人工复核。省略某段时，摘要未提供对应计数；截断时，计数只覆盖已检查的条目。

恢复链逐阶段保留失败、零命中、超时、未执行和来源未绑定，后续成功不覆盖前段缺口。选定范围恢复、合成样本验收、真实样本验收及案件闭环分别报告；模拟原函数不等于独立算法，字段/符号候选不等于完整结构或原始名称。

证据归档见 `EVIDENCE-ARCHIVE.md`：存储成功不提升业务、闭环或复核状态；归档原值与源路径未脱敏。

## 4. 案件分析流程与闭环口径

**调证优先级**（覆盖工具默认的高敏物证优先）：
1. 可依法调证的后端服务器：先证明端点属于 App 业务后端，再按辖区和可达法律渠道定调证对象。IP 资源持有者/起源 ASN、承载或 CDN 服务商、域名注册主体、ICP 备案主体是不同角色；ICP 只证明备案登记，不是云服务商。CDN/PSL 边缘不得写成 Origin 或运营者，但分发服务商可调账户、绑定域名、回源配置、访问日志。任何一层都不能单独证明端点由 App 运营。
2. 运营基础设施：后台入口、自建 IM/C2、短信转发、硬编码后端凭据。发现凭据不构成登录或访问授权。
3. 境外/辖区未知基础设施：被动归属，分层列边缘、承载方、Origin 候选、运营者。未经授权不主动探测。
4. 资金与高敏物证：默认降低展示优先级；需要资金线或身份线时再按授权展开。HTML/PDF/JSON/文书是受控内部视图，对外发布必须另做经审核的安全投影。

**流程**（只执行本次范围与授权内的步骤）：
1. 静态：`analyze` → `report.json` + `digest`。
2. 动态（已授权设备）：要明文优先 TLS keylog + tshark 被动解密。`auto` 默认三轮观察，各轮分别留档，计数不跨轮拼接。Root 设备上基线可读且判据建议旁路时，`auto` 默认 `--auto-bypass` 自动执行 Pass-2，可用 `--no-auto-bypass` 或显式 `--antidetect off` 关闭。
3. 富化/判型：读逐目标、逐来源回执，区分 `hit` / `no_record` / `failed` / `skipped` / `disabled`；命中少可能是真无记录。
4. 降噪：剔反诈拦截页和大厂共享端点；CDN 边缘不当落地机。
5. 串案（已提供授权库时）：独特字值跨案自查。共享 native SHA、证书、域名、包名或被动 JA4/JA4S/JA4X 不等于同族或同一主体，须排除公共库、SDK、壳、构建链和正版重打包继承。
6. 五层闭环：`fxapk case close`，逐目标核验 ①运行时业务证据 ②IP 资源持有者 ③起源 ASN ④云/IDC/CDN 分发关系 ⑤最终调证对象。CDN 没有 Origin 必须保持 `partial`。
7. 验收：只有 `report.meta.closure.status=complete` 才能称证据闭环。`partial`/`failed` 原样汇报 `gaps` 与 `next_actions`。`case close` 与 `auto --strict-case` 退出码 `0/5/6` = `complete/partial/failed`。

**动态证据口径**：`capture status=done` 只表示采集流程完成；`case close` 只有同一公网业务候选同时满足目标 App 归因、业务端点判定和双向载荷门且 APK 身份明确（`which != "unknown"`）才判 `complete`；`modified-runtime` 始终保留审计标签且不入 `OBSERVED_CONTACT_SOURCES`，默认允许已核验目标 UID 双向业务载荷的 `modified-runtime` 或独占 5-tuple 双向载荷的 eBPF 证据结案，传入 `--strict-unmodified-closure` 时严格将 `modified-runtime` 封顶 `partial`；归因不唯一或 APK 身份未知永不得 `complete`；只有通道或零业务流量为 `failed`。探针线索的 confidence 是 advice 的投影：单源待核→LOW、建议调证→MEDIUM，只有 merge 阶段与静态/pcap 二次印证才升 HIGH。

**不会自动发生、需按范围手动补**：`corpus add`（库根须 `--corpus`/`FXAPK_CORPUS` 指向工作树外，否则 exit 2）；`corpus seen`/`shared-native`；`config-channel`（前缀与基域由你从样本常量判断）；`port-normalize`（声明端口来自你的解密结果）。

**报告信号即下一步**：
- `NATIVE-RUNTIME-ADDRESSING-PLACEHOLDER`：回环占位地址不调证；真后端由 `.so` 运行时经下发通道决定，转动态抓包或逆向下发通道。
- `meta.native_lib_hashes`：入库后 `corpus seen <sha> --by so_sha256` 召回，再排除公共组件。
- 解出 raw 端口：用 `port-normalize` 与实测端口配对反推规则；`ambiguous`/`degenerate` 时不硬套。推导值必须标注，不可当实测。
- `DEX-STRING-POOL-OPAQUE`：是关于报告可信度的警告——字符串池类分析器的「未发现」不可解读为「不存在」。
- `APK-CORE-NAME-DECOY-ENTRIES`：绝对路径诱饵条目，别用落盘解压工具展开该样本；不宜单独当家族锚点。

即时研判简报包含应用名、SHA-256 前 12 位、`app_classification`、可调证后端（最多 6 条，含运行时关系、资源归属、承载、Origin 与调证对象）、运营端线索、境外或辖区未知候选的画像覆盖及后续取证动作。注明未核实项与风险，正式报告仍按原要求交付。

## 5. 读结果

读 leads 之前先过两道闸：

1. **`visibility`**：本次实际看到了什么。`sources` 给 manifest/dex/java/native/resource/runtime 各自可见性（`complete`/`partial`/`stub_only`/`opaque`/`unavailable`/`unknown`，java 另有 `timeout`/`failed`）；`blocked_claims` 列出无资格下的穷尽性结论——对应的「未发现」不得写成「不存在」；`next_actions` 说明怎么补。它与 `analysis_status`（工具跑没跑好）是两码事。
2. **`repack_identity`**：`self_built` 逐资产排除公共组件后才作候选；`repack_suspected` 默认隔离可能继承的原厂/SDK 资产（降档为 `待核`），仅对具备明确独立植入/C2 特征的线索选择性豁免隔离；`unknown` 人工核。工具只说「疑似重签名」，永远不说「植入了什么」。

然后：`findings`（CRITICAL/HIGH/MEDIUM 事实判断，`counts.omitted` 告诉你省了多少）→ **leads**（`category`/`value`/`subject`/`advice`/`where_to_request`/`evidence_to_obtain`/`notes`，优先 advice=建议调证）。

境外画像：`meta.overseas_targets` 是 **profile-only** 投影（只列 Shodan/CT 有实质画像的主机），必须同时读 `overseas_target_coverage` 与 `summary.overseas_*` 计数；「已画像 0」不等于「候选 0」。五层归因在 `endpoints[].enrichment["attribution"]`：`resource_holder → origin_network → hosting_provider → edge_provider → service_operator`，per-IP 产链；`service_operator` 绝不从 IP RDAP、BGP ASN、云/IDC 托管、CDN 边缘或 Shodan AS 推断，仅按优先级采信三类正向核验来源（已哈希绑定 `subpoena_return` > 已验证非共享 CDN 的 OV/EV TLS 叶子证书 Subject `O` > 已命中有效 ICP 备案主体），其余恒 unknown。**IP 落在某云厂商 ASN ≠ App 由该厂商运营。**

## 6. 可选插件

已安装的插件默认启用，启用不等于授权浏览器、设备或联网；缺插件或工具链记覆盖缺口，不自动安装依赖。

- `fxapk-rea` 网页观察按 `skills/fxapk-web-evidence/SKILL.md` 执行：先读 `meta.web_observation_plan.agent_handoff` 与最新补采回执，handoff 不是授权；无网页信号且无明示材料不动作，`mode=off` 保持关闭。真实 Android WebView 尚未实机验收。
- 证据档位：未绑定上下文的网页观察、无卷宗佐证的 Native 恢复、`derived-native`（Flutter）与 `derived-hermes` 静态候选都不是直接证据，维持 `待核`/`review` 档，不触发自动联网富化、不晋级闭环。Flutter 仅合成回归与产物级验收，未做真实样本验收；其 `query` 与证据包未脱敏。
- `fxapk-ebpf`：解读缺事件前须先查回执 `registered_probes`；单向/共享 5-tuple 保持 `review_only`。`collect` 在隔离实例 `tracefs/instances/fxapk_<nonce>` 中启用探针，`finally` 卸载，超时与卸载失败记入回执 `gaps`；回执 `closure_status_effect="none"`。
- `fxapk-mcp`：仅暴露 8 个只读脱敏工具（`corpus_match`、`evidence_slice`、`blocked_claims`、`five_layer_attribution`、`provider_roles`、`evidenced_actionability`、`subpoena_receipts`、`decode_provenance`），不补造观测、不提升闭环。

## 7. 环境准备

改代码前 `git config core.hooksPath .githooks` 开提交前泄漏扫描。夹具优先用保留地址和域名；文档里不要把泄漏扫描的豁免 token 连写成完整形态。真机验收见 `DEVICE-ACCEPTANCE.md`。

## 8. 联网富化

两遍门控：第①遍归属形成辖区候选；第②遍只对境外+未知端点收集承载、边缘、Origin 候选。不向目标业务服务主动探测。`exposure` 技术栈指纹是零网络映射，只作弱候选。`enrich batch` 默认 `--dry-run` 只估配额，确认后 `--no-dry-run`。源不适用与查无记录分开标注——工具失败 ≠ 阴性。
