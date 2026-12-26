# Q1-B 形式化不变量

## 离线模型报告投影契约

`offline_model_review` 恒为 `heuristic_candidate`，且 `review_only=true`。RD6 仅投影 `ok` 或 `unavailable`。RD8 仅在 `available` 时计数已记录的前缀候选，最多 32 条。RD9 最多检查 2,000 个端点条目，RD11 最多检查 128 条证书记录，两者的计数仅覆盖已检查的条目。投影的用途限于人工复核。

状态：controller 已在本地隔离 Z3 运行时中执行完整 formal 套件并全部通过（256 项，13.84 秒，含 `coverage_lattice` 测试）。所有模型均为有限抽象，来源标签如实标注；不构成运行时、设备或线上行为保证。所有输入均为安全合成数据。依赖可选包 `z3-solver`，缺失时整体 skip。

证明对象是每个文件内的有限 Z3 模型；与生产代码的关系只由 L1 逐点交叉核对建立，且仅覆盖所列抽象状态。

## 1. 可见性穷尽性主张

- 文件：`tests/formal/test_z3_visibility_claims.py`
- 被测：`fxapk.core.visibility._derive_claims`；L2 侧 `blocks_claim` / `evaluate_closure` 的 visibility gate。
- 不变量：任一依赖源确证不可见 → 主张非 eligible 且进入 blocked（UNSAT 违规）；依赖源 unknown 同样阻断。
- 控制：全 complete 时主张成立（SAT）；突变体验证灵敏度。
- 范围外：`_ordered_visibility` 的 meta→source 投影规则。

## 2. 闭环 capture-quality 门

- 文件：`tests/formal/test_z3_closure_gates.py`
- 被测：`fxapk.core.closure.gates.evaluate_capture_quality`、`evaluate_closure`。
- 不变量：缺同轮双向业务证据 → 不得 complete；APK 身份 `unknown` 永不得 complete；`modified-runtime` 始终保留 `runtime_variant="modified-runtime"` 审计标识（默认模式 `strict_unmodified_closure=False` 仅在目标 UID 双向业务载荷核验通过且 APK 身份明确时允许 complete；开启 `--strict-unmodified-closure` 时严格封顶 partial）；CDN origin 缺失在 `evaluate_closure` 聚合为缺口。
- 控制：满足全部条件存在 complete（SAT）；216 点有限域笛卡尔积跨 `strict_unmodified ∈ {False, True}` 与生产函数逐点差分对拍。
- 已覆盖：两轮实际 sequence 求值及 4 轮含 `bypass` 轮核验；禁止跨轮 pooling，并含阳性控制。
- 假设：计数截断到 {0,1,2}，门控只区分 0/非0/严格大于。
- 范围外：`_capture_meta` 派生。

## 3. Phase2 判决 replay stale

- 文件：`tests/formal/test_z3_phase2_decision.py`
- 被测：`fxapk.core.phase2.chain.replay_stale`（委派 `is_stale`）。
- 不变量：`decided_against.inventory_fingerprint` 缺失、非 SHA-256、或与当前清单指纹不同 → 必须 stale（"not stale" UNSAT）。
- 控制：指纹一致 → 非 stale（SAT）。
- L1：声明 {无 decided_against, 缺失, 非 SHA, fp_a, fp_b} × 当前 {fp_a, fp_b} 逐点比较。
- 已覆盖：`run_gate` 与抽象模型在 conflict / unbound / excluded-runtime 上逐点比较，使用 8 个真实生产用例（G2/G3/G8），另含 stale replay。
- 假设：`is_stale` 只做 `!=` 比较，两个合法指纹足以代表相等/不等。当前指纹非法时抛 `ChainError`，单独断言，不在模型内。
- 范围外：`fxapk.core.phase2.decision` 的记录校验、判决图校验（`validate_decision_record`、`validate_decision_graph`）。

## 4. 证据作用域

- 文件：`tests/formal/test_z3_evidence_scope.py`
- 被测：`fxapk.core.evidence_scope.serialized_has_case_evidence`（含 `fxapk.core.models.evidence_source_is_direct`）、`project_serialized_closure`。
- 不变量：
  - scope 不是精确令牌 `case_evidence`（含带空白、缺失、batch_reference、legacy_unspecified）→ 非直接证据（UNSAT）；
  - 来源 `derived-native` / `external-web-observation`（strip+casefold 后）→ 非直接证据（UNSAT）；
  - 投影不升级：非 complete 输入不得输出 complete（UNSAT）；complete 但 targets 缺失/为空 → failed。
- 控制：case_evidence + 直接来源 → 直接证据（SAT）。
- 已覆盖：`Lead.is_runtime_contact` / seen 及 runtime-observed consumer 与 source/scope 域比较；保留 serialized closure 检查。
- 假设：单条 ref 抽象；来源取有限代表值；非字符串来源视为直接（生产代码现行语义）。

## 5. coverage_lattice 秩有效性

- 模型：8 个可见性状态，显式秩向量；对生产实现的全部有序 8×8 状态对逐一比较。
- 不变量：合并结果秩 = 两者秩的最大值（worst rank）；任何观测为非 complete 的状态合并后不得变为 complete。
- 控制：显式 complete 与 unknown 的阳性控制。
- 性质：秩语义定理，不是 payload 顺序证明。
- 结果：在所测有限域内未发现生产代码反例。

## 6. 调证回执链与独占原子发布（NX-1B）

- 文件：`tests/formal/test_z3_subpoena_chain.py`（依赖可选 `z3-solver`；本轮文档更新未执行测试，执行状态以最近一次 CI/本地运行为准）。
- 被测：`fxapk.core.subpoena_return` 中的 `can_complete_chain`、`evaluate_chain_status`、`project_closure_after_return`、`hop_is_confirmed_pending`、`can_publish_exclusive_output`。
- 不变量：
  - 回执链完结：未绑定基线报告、未核验本地原件字节、非直接 `case_evidence` 作用域、溯源无效、未生成规范 `claims_sha256` 封签、缺乏哈希绑定核验（清单自述字段以 `SELF_ASSERTION_REJECTED` 拒绝）、空回执列表或仍有 `pending` 下一跳 → 永不为 `complete`（UNSAT）；全部满足且无待办下一跳存在 `complete`（SAT），并与生产函数做有限域穷举差分比对。
  - 有条件闭环晋升（Sound Conditional Promotion）：未核验、未封签、非 `case_evidence` 或仍有待办下一跳的回执链永不晋升闭环（UNSAT）；闭环门禁未全部满足时永不晋升（UNSAT）；致命 `failed` 或 `None` 闭环永不晋升（UNSAT）；原为 `complete` 但存在未完结或未核验回执时必须降为 `partial`（UNSAT）；仅当全链经 `claims_sha256` 封签核验完结且所有闭环门禁满足时，确定性将 `partial` 晋升为 `complete`（SAT，且结果不为 `complete` 为 UNSAT）。
  - 下一跳发函资格：任一绑定、字节核验、直接作用域、溯源、确认、待办状态、目标格式、受文方或取证清单条件不满足 → 永不具备发函资格（UNSAT）。
  - 独占原子发布：目标已存在、目标或其祖先含符号链接、或与任一输入路径互为别名 → 永不发布（UNSAT）。
- 范围外：文件描述符固定、Windows ACL 保护检查与 JSON 字节流上限由单元测试而非有限 Z3 模型覆盖。

## 7. 有界只读 MCP 投影与解码溯源边界（NX-2 / NX-3A）

- 文件：`tests/test_mcp_readonly.py`（确定性契约与零泄漏测试，非 Z3 模型；本轮文档更新未执行测试）。
- 被测：`plugins/fxapk-mcp/src/fxapk_mcp/provenance_views.py`（`evidenced_actionability`、`subpoena_receipts`、`decode_provenance`）。
- 契约不变量：
  - `evidenced_actionability`：仅输出白名单离散等级、信号码与复核门控码；调用核心时强制 `evidence_values="omit"`；旧版脱敏云凭据标记（`=[REDACTED]`）恒为 `blocked`；恒保持 `ownership_likelihood_scored=false`、`operator_identity_asserted=false`、`requires_human_authorization=true`、`automatic_provider_contact=false`；绝不回显原始目标、受文方、凭据或路径。
  - `subpoena_receipts`：报告级只读投影恒 fail-closed（`chain_complete=false`、`independently_authenticated=false`、`closure_promoted=false`、`confirmed_pending_hop_count=0`、`review_only=true`、`scope` 中的 `case_evidence` 降为 `legacy_unspecified`），剥离原始回执/跳点 ID、保管编号、时间戳原值、文件路径、目标地址与受文方/取证文本。
  - `decode_provenance`：仅投影规范 64 位摘要、步骤/算法形态枚举、归因与截断标志及白名单缺口码；强制 `runtime_observed=false` 与 `establishes_operator=false`；外层或条目 `decode_eligible=false`（含动态/缺失/歧义参数）恒排除在可解码计数外，参数完备且带确定性密钥/IV（或 ECB/GCM）的 `javax.crypto.Cipher` 与次级配方纳入可解码资格；绝不回显密钥、IV、AAD、明文、URL、归档成员路径、`recipe_id` 或原始后端；超扫描/输出上限时向上传播为 `truncated=true` 与 `status="partial"`。

## 8. 周报 #001：归因、覆盖与可复核性（WK01-B）

- 文件：`tests/formal/test_z3_wk01_eight_invariants.py`、`tests/test_tzrat_cohosting_counterexamples.py`。
- 1：跨视图相似度不能替代原始 APK 哈希绑定；对拍采集对照回执的同原件门禁。
- 2：跨会话评估须按会话隔离训练集与测试集；当前没有流量跨会话训练入口，仅校验参考切分契约。
- 3：未评估不等于无流量；对拍采集质量判定的解析失败原因。
- 4：相同网络指纹不能反超 UID 归属门；对拍端点归属裁决。
- 5：共享基础设施不能确证运营者；同 IP 异端口、同 CDN 异租户、共用证书、历史 IP、离线 BGP、同名线索均覆盖合成反例。
- 6：运行时修改不同于原始运行证据；始终保留 `runtime_variant="modified-runtime"` 审计标识且不混入 `OBSERVED_CONTACT_SOURCES`，对拍默认解锁与 `--strict-unmodified-closure` 严格封顶及 `identity=unknown` 恒阻断门。
- 7：后续成功不能擦除已证实的覆盖缺口；对拍运行清单的持续降级。
- 8：重复导入幂等，串并行产物一致；对拍运行清单合并的规范字节，另由流量及分析器回归覆盖实际执行路径。

Z3 校验有限谓词；生产对拍是合成回归，不代表真实设备验收或任意程序行为的证明。
## 未覆盖

- 无新增未覆盖项；各节所列假设、范围外限制及未在当前 worker 中重跑验证的说明均有效。

## 不匹配报告

未发现经验证的生产代码 Z3 反例。早期的 import / mutation 失败来自测试 harness，不是生产代码问题。

## 9. 跨平台静态分析边界（iOS / Windows）

- **纯静态与单描述符防篡改**：`ios_loader`、`windows_loader`、`msi_ole_loader`、`pe_static` 与 `macho_static` 仅执行有界只读解析，绝不执行样本代码、不调用 `adb`，且通过 `O_NOFOLLOW` / 重解析点拒绝与读写前后 `fstat`（ZIP 配合 EOCD 截断视图）防 TOCTOU；超出 24 MiB 预取预算的 `.ipa` 与便携 `.zip` 成员仅在启用 `parser_worker` 隔离会话时按需有界回读（校验长度、CRC、本地头与大小写折叠唯一性）。
- **预算与重叠切片防炸弹**：ZIP、ASAR、PyInstaller、MS-CFB 扇区链、MSI 字符串池与 CAB 解压/文件切片均受固定字节、条目与深度上限约束；超限、不支持的 CAB 压缩（`LZX`/`QUANTUM`）、缺失外部 CAB、加密 ZIP 成员或未展开的 NSIS/Inno/7z 自解压附加层（`pe_installer_overlay_unextracted`）均显式落入 `coverage_gaps` 与 `visibility`（`partial`），绝不静默丢弃。
- **签名与侧载诚实口径**：PE Authenticode 执行纯本地验签（`pe_static.authenticode_verification`：逐项核对叶子证书公钥签名、`messageDigest` 与 PE 映像摘要，嫁接证书判 `unverified:image_digest_mismatch`，仅本地验签通过时方可进入语料库强锚，仍不在线校验 CA 信任链与吊销）；MSI 外层 `\x05DigitalSignature` 与 iOS CMS 仍为结构化信封解析（`cms_envelope_unverified`）；`cms_unexamined` 与 `unknown` 伴生 DLL 绝不误判为未签名侧载。
- **原始物证保留与脱敏边界**：本地 `report.json`、HTML、CSV 与 `letters` 保留提取到的完整明文属性、URL、PDB 路径与快捷方式参数；默认有限脱敏严格收敛于 `digest`（`--redact`）与只读 `fxapk-mcp`。

## 10. 管线取消检查点与历史解析隔离（PB-1 / C3）

- **StageHub 取消检查点与单调发布**（`tests/formal/test_z3_stage_cancellation.py`，被测 `fxapk.core.hub.StageHub`）：任一阶段发生自身或嵌套 `KeyboardInterrupt` 取消后，该阶段及所有后续阶段均不向 `stage_status` 发布运行或成功记录（反例 UNSAT），取消前正常结束的阶段照常发布。
- **历史解析时间窗隔离**（`tests/formal/test_z3_historical_isolation.py`，被测 `fxapk.core.closure.historical.window_covers_incident`、`fxapk.core.closure.sources._build_historical_resolution_targets`）：被动 DNS 历史记录仅在时间四元组齐全且 `created <= first_seen <= incident_at <= last_seen` 时判 `case_evidence`（反例 UNSAT，有限域边界点逐点对拍一致）；无论时间窗是否覆盖，历史记录绝不写入 `dns`、`resolved_ip_enrichment` 或 `resolved_ip_selection` 当前解析字段，历史目标闭环恒封顶 `partial`。

## 2.4 离线候选复核门

流窗口只在已绑定同一目标 UID 的有限范围评估；跨视图只给候选；排序只在同级且证据已核验时生效。提示分数不能改变原件哈希绑定、归属、闭环或缺口。见 `test_z3_rd14_meta_triage.py` 的 28 项反例检查。
