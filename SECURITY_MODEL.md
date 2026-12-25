# 威胁模型：s-silt/fxapk

> 仓库维护者确认的安全扫描威胁模型：攻击者、资产、范围外项均已确认。无基础设施仓库——fxapk 只在本机/分析机运行，无开发者运营的服务端。组件名用于跨扫描对齐发现，改名需同步扫描配置。

`offline_model_review` 将已保存报告视为不可信输入，仅输出固定状态、固定用途标记、有界计数和截断标记。投影全程离线，只读取报告内已记录的字段。

## 1. 系统概览与信任边界

fxapk（命令别名 `fxapk`）是跨平台调证取证 CLI（支持 Android、iOS 与 Windows 静态分析及授权设备/网页采集，Python ≥3.11，PyPI 发布），分析员/agent 在本机运行 `fxapk analyze|auto|capture|case close|corpus ...`（`fxapk/cli.py`、`fxapk/commands/`）。产物（`report.json`、digest、corpus、phase2 包、文书）用于调证决策。

信任边界：
1. **恶意样本（Android / iOS / Windows）→ 分析机**：Android 侧由 androguard/apkInspector 解析（`fxapk/core/apk.py` 及其拆出的 `_apk_dex.py` / `_apk_manifest.py` / `_apk_split.py` / `_apk_streaming.py`：有界解压 shim `_bounded_extract_file_based_on_header_info`，单文件 500MB / 缓存总量 256MB 上限；两遍有界流式二进制 AXML 与包名交叉校验 `_decide_manifest_package`；nsmap 净化 `_sanitize_nsmap`；`core/parser_worker.py` 受 Job Object / 进程树监管的单包常驻单 FD 隔离会话；同一隔离会话也为 iOS `.ipa` 与 Windows `.zip` 按需有界回读超出 24 MiB 预取预算的成员，并校验长度、CRC 与本地头文件名，默认模式下这些成员登记读取失败）、JADX/Ghidra/aapt 子进程（`fxapk/analyzers/jadx.py`、`fxapk/core/tools.py`、`fxapk/core/jadx_index*.py`）；iOS 侧对 `.ipa`/`.app`/Mach-O/CMS 描述文件执行纯标准库有界解析（`ios_loader.py`、`macho_static.py`、`cms_pkcs7.py`）；Windows 侧对 PE32/PE32+/ASAR/PyInstaller/MS-CFB OLE2 `.msi`/`.cab`（含 `MSZIP` 滑动窗口与解压总预算防炸弹）/便携 `.zip`/`.lnk`/`.url` 执行纯标准库有界解析（`windows_loader.py`、`pe_static.py`、`asar_pyinstaller.py`、`msi_ole_loader.py`，PE Authenticode 执行本地映像摘要与叶子证书签名核验 `pe_static.authenticode_verification`，嫁接证书判 `unverified:image_digest_mismatch` 且不在线查信任链/吊销，MSI 外层 `\x05DigitalSignature` 仍标 `cms_envelope_unverified`，不将 `cms_unexamined` 误报为未签名，NSIS/Inno/7z 自解压附加层不展开并记 `pe_installer_overlay_unextracted`）；上述形态经统一单描述符魔数路由（`sample_intake.py`、`sample_loader.py`）接入 51 个分析器（`fxapk/analyzers/`）与进程池快照（`fxapk/core/snapshot.py`、`pipeline.py`、`hub.py`，pickle 只在本机进程间）。
2. **第三方富化服务 → 分析机**：WHOIS/RDAP/DNS/ASN/ICP/Shodan/crt.sh/FOFA/Hunter/Spamhaus（`fxapk/enrichers/`；`_http.py` `CappedSession` 流式限响应体、自行逐跳跟随重定向并在跟随前拦截）。API 密钥来自项目根 `.env`（`fxapk/core/dotenv.py`、`secrets.py`）。
3. **分析机 ↔ 测试设备**：adb/Frida/tcpdump/mitmproxy CA、可选 Root `eCapture`（eBPF uprobe 零注入 TLS/QUIC 明文采集后端，`fxapk/dynamic/capture.py`）与显式授权 `fxapk ebpf collect`（`fxapk/dynamic/`、`fxapk/core/device.py`，subprocess 列表参数 + 超时）；样本在设备上运行，其流量、Frida 回传消息回到主机（`probe_ingest.py`、`pcap_ingest.py`、`tshark_backend.py`、`merge.py`）。
4. **网页/HAR/CDP → 分析机**：`analyze-web`（默认被动归属富化，不抓样本 URL，支持 `--enrich all|attribution-only|offline` 与 `--offline`）、`fxapk/analyzers/web_har.py`、`web_evidence.py`；可选 REA 插件（`plugins/fxapk-rea`，已安装时按命令懒加载默认启用，可通过 `FXAPK_DISABLE_REA=1` / `FXAPK_ENABLE_REA=0` 或 `--disable-rea` 显式关闭，`.env` 禁止注入启停开关）。
5. **DEX 查询隔离进程**：`plugins/fxapk-asc` 由 `fxapk/core/dex_query.py` 以 `python -I -m fxapk_asc.worker` 子进程调用。
6. **插件加载与隔离边界**：`fxapk/plugins/registry.py` 只加载 `_ALLOWED` 白名单内的 entry point（`android_ui`、`rea`、`flutter`、`hermes`、`ebpf`），并校验发行包名、入口点字符串、`PLUGIN_API_VERSION` 与唯一性（重复入口点拒绝加载）。`fxapk-hermes` 以 `python -I -m fxapk_hermes.worker` 隔离子进程（`proctree.run_owned` 限时限输出）纯离线静态解析 `.hbc`，不执行字节码、不联网；`fxapk-mcp` 不走 `fxapk.plugins` registry，作为独立只读 MCP stdio 进程运行，`--corpus-root` 仅在启动时由宿主指定、不作工具参数，仅暴露 8 个白名单只读脱敏视图（含 `evidenced_actionability`、`subpoena_receipts`、`decode_provenance`），语料库根目录的用户所有权与组/全局不可写校验仅在 POSIX 下由 `_assert_posix_root_permissions` 执行（Windows 上校验本地驱动器、绝对路径及无 UNC/重解析点/junction/符号链接，不校验属主 DACL；硬链接校验适用于普通输入文件），仅在通过有界权威 JSONL 与 catalog 独立校验、首轮一致、确认无 `-wal`/`-shm`/`-journal` 旁文件且逐行校验摘要后才经 `mode=ro&immutable=1` 零写入复用既有已完成 checkpoint 的派生 SQLite 索引（否则透明回退权威 JSONL），有界读取且仅返回白名单窄元数据（无原始目标/受文方/保管编号/路径、密钥/IV/AAD/明文或异常堆栈，报告级回执投影恒 fail-closed 不升级验证或闭环状态）。
7. **样本派生数据 → 报告/文书**：Jinja2 HTML（`fxapk/report/html.py`，`select_autoescape`）、PDF（`pdf.py`）、文书（`letters.py`，Markdown 出口 `_md_safe`）、CSV `export`、digest（有限脱敏 `fxapk/core/redact.py`）。
8. **案件库与证据归档**：corpus（`fxapk/core/corpus*.py`，库根须在工作树外，fail-closed 哈希校验；`core/atomic.py` 与 `core/corpus_catalog.py` 在 POSIX 上对新建缺失目录用 `0700`、对独占临时文件与锁文件用 `0600`，不静默改写既有目录权限；Windows 上模式位不映射为仅属主 ACL，仅保留独占创建与原子发布，访问隔离依赖父目录 ACL）、`core/evidence_archive.py`（ZIP64/Zstd/DEFLATE 有界读取与原子发布）、phase2 不可变包（`fxapk/core/phase2/`）、`lead restore|replay`、`regress`。
9. **本机其他进程**：共享分析机上的低权限用户/进程可读写临时目录、缓存（JADX 索引分片、run ledger）、`.env`。
10. **供应链**：`.github/workflows/ci.yml`（含 Hypothesis 属性门禁、Z3 不变量校验与锁定的 Linux 进程所有权检查）、`release.yml`（顶层只读，`publish` job 声明 `id-token: write`/`contents: write`/`attestations: write`，在发布前运行 `tools/verify_release_license.py`、`tools/release_preflight.py` 与离线 wheel 插件注册契约冒烟 `tools/release_plugin_smoke.py`，将 [发行包清单](tools/release_preflight.py) 声明、且通过预检的 8 个发行包（核心与 7 个插件）共 16 份 `.whl`/`.tar.gz` 归档及 `SHA256SUMS.txt` 作为 GitHub Release 附件发布，并另行经 `actions/attest-build-provenance` 为这 16 份归档生成构建来源证明（不作为 Release 附件文件），而 PyPI Trusted Publishing 仍仅上传核心 `dist/` 归档，不上传 7 个插件的 `plugin-dist/` 发行包）、`release-evidence-check.yml`（无发布权限的 PR/手动演练工作流，仅构建并核验上述 8 包 16 份归档的许可与清单上传/回读，不发布也不生成来源证明）、`requirements.lock`、提交前泄漏扫描（`fxapk/core/leakscan.py`、`.githooks/`）。
11. **已保存材料与恢复回执 → 分析机**：`core/fetch_intake.py` 调用可信本机 fxfetch CLI，读取其 handoff、ZIP 与原始包（APK/IPA/EXE/MSI/ZIP）；`core/offline_review/` 读取哈希绑定的 DEX/ELF/内存/日志，部分任务交给有界子进程；`dynamic/recovery.py` 接收显式 PID/范围的设备回传。输入哈希不证明来源真实性；详细回执、源码和子进程日志含受控原值。

## 2. 主要组件

| 组件 | 覆盖代码 |
|---|---|
| fxapk-Static | `fxapk/core/apk.py`、`_apk_*.py`、`hub.py`、`sample_intake.py`、`sample_loader.py`、`ios_loader.py`、`macho_static.py`、`cms_pkcs7.py`、`windows_loader.py`、`pe_static.py`、`asar_pyinstaller.py`、`msi_ole_loader.py`、`dex_string_deobf.py`、`fxapk/analyzers/`、`fxapk/config/`（含远程配置拉取 `fetch.py` 的 SSRF 守卫）、`fxapk/core/`（解析、JADX 索引、快照、pipeline、config-probe、web/HAR 摄入） |
| fxapk-Dynamic | `fxapk/dynamic/`（含 `_capture_*.py`、`_pcap_*.py`、`_merge_*.py`）、`fxapk/core/device.py` |
| fxapk-Enrich | `fxapk/enrichers/`、`fxapk/core/enrichment*.py`、`fxapk/core/closure/`、`fxapk/attribution/`、`fxapk/network/`、`fxapk/core/dotenv.py`、`secrets.py` |
| fxapk-Output | `fxapk/cli.py`、`fxapk/commands/`、`fxapk/report/`、`fxapk/core/corpus*.py`、`_corpus_*.py`、`fxapk/core/phase2/`、`redact.py` |
| fxapk-Plugins | `plugins/`（rea、asc、android-ui、flutter、hermes、mcp、ebpf）、`fxapk/plugins/`、`fxapk/core/dex_query.py` |
| Build-Release | `.github/workflows/`、`tools/`、`skills/`、`.githooks/`、`fxapk/core/leakscan.py`、`pyproject.toml`、`requirements.lock` |

## 3. 入口点与可达者
- 输入文件：Android（APK/XAPK/APKS/目录）/iOS（`.ipa`/`.app`/Mach-O/描述文件）/Windows（`.exe`/`.dll`/`.msi`/便携 `.zip`/目录）/HAR/report.json/corpus/phase2 包/web-supplement JSON —— 样本作者可控（样本及其派生内容），或经他人转交的案件材料。
- 富化 API 响应 —— 第三方服务、中转或网络中间人可控。
- 设备回传：Frida 消息、PCAP、TLS keylog —— 设备上运行的样本可控。
- CDP trace / 网页 —— 网页作者可控。
- 环境变量与 `.env`、共享缓存/临时目录 —— 本机其他进程可能可写/可读。
- CLI 参数 —— 分析员控制，**视为可信**（维护者确认）。
- CI/发布流水线、依赖 —— 供应链攻击者。

## 4. 资产与敏感度（维护者确认：以下四项全部为最高优先级）
- **分析机完整性**：恶意样本/输入导致的代码执行、路径穿越写文件、资源耗尽。
- **证据完整性与可信度**：report.json、corpus、phase2 包、哈希被操纵，导致错误归因、伪造 `closure.status=complete` 或错误调证对象。
- **富化 API 密钥**（`.env`）：泄露到日志、报告、第三方中转或重定向目标。
- **案件敏感数据**：线索中的个人信息、资金线；未声明出口的泄露。
- 次要：测试设备（已授权专用机，`doctor`/`auto` 按设计修改）。

## 5. 攻击者画像（维护者确认：全部都算）
1. **恶意样本作者（Android / iOS / Windows）**：构造畸形 ZIP/DEX/AXML/ELF/Mach-O/plist/PE/OLE2/CAB/LNK、诱饵绝对路径条目（`APK-CORE-NAME-DECOY-ENTRIES`）、压缩炸弹、注入型字符串（HTML/CSV/Markdown/终端转义）、伪造运行时流量与 Frida 回传，干扰归因。
2. **恶意网页/HAR/CDP 来源**。
3. **恶意或被劫持的富化服务/第三方中转/网络中间人**：超大、畸形、注入型响应，诱导重定向窃取密钥。
4. **本机低权限进程/其他用户**：篡改缓存、临时文件、corpus，读取 `.env`、报告。
5. **供应链**：CI/发布流程、依赖、插件包。

## 6. 现有控制
- 有界解压与 DEX 提取总量上限；AXML 包名交叉校验；nsmap 净化；Jinja2 autoescape；Markdown 出口 `_md_safe`。
- `CappedSession` 限响应体、拒 requests 隐式重定向、逐跳拦截；FOFA 禁 URL 内嵌凭据/禁降级 HTTP/不跨地址重定向发送密钥；`FXAPK_HTTP_RATE_LIMITS` 准入。
- 测试在 HTTP 目标层拒绝外网。
- corpus 须在工作树外 + fail-closed；`load_materialized_manifest` 按 `DERIVED_INDEX_MIN_ROWS=256` 分流（小库直接流式读权威 JSONL+catalog，避免不必要地创建 SQLite WAL 与 ACL 开销；大库在受支持 SQLite 上使用 WAL 派生索引）；POSIX 下新建语料库缺失目录用 `0700`、独占临时文件与锁文件用 `0600`（Windows 上保留独占创建与原子发布，不宣称提供等效仅属主 ACL）；phase2 不可变清单、路径校验拒绝父目录段（`..`）与覆盖审计。
- `EvidenceArchive`（`core/evidence_archive.py`）校验 ZIP 成员原始名 `orig_filename == filename`、本地头文件名一致、NFC+casefold 去重（重复索引项返回结构化错误）、及非目录/非加密普通文件约束；`tools/verify_release_license.py` 在发布归档校验范围内对 wheel 同样要求 `orig_filename == filename` 与规范路径，并在 sdist（tar.gz）读取时以 `_TarBudget` 限制解压总量并拒绝符号链接、硬链接与稀疏文件。
- ASC 与 Hermes 隔离子进程（`python -I`）；插件 entry point 白名单与发行包/入口点精确核验；REA 与 eBPF 已安装时按命令懒加载默认启用（核心命令与 `--version` 零插件导入，可通过 `FXAPK_DISABLE_REA=1`/`FXAPK_DISABLE_EBPF=1`、`FXAPK_ENABLE_*=0` 或 `--disable-rea`/`--disable-ebpf` 显式禁用，且 `.env` 不允许注入）；eBPF 的 `capabilities` 与 `locate-offsets` 保持纯离线零子进程核验 ELF 静态偏移，仅显式 `fxapk ebpf collect` 在已授权 Root 真机受控注册并在退出时卸载 tracefs `uprobe_events`（探针在隔离实例 `tracefs/instances/fxapk_<nonce>` 中启用，超时与卸载失败记入回执 `gaps`）；`analyze-web` 仅读本地落盘证据且强制被动模式（支持 `--enrich all|attribution-only|offline` 与 `--offline`）；有界离线 UniApp/DCloud 分析器限文件数、节点与字节预算、遍历配置子树并保留完整 URL 路径与查询参数（拒绝 userinfo `@`、畸形地址与不安全控制字符）；本地 `report.json` 保留原始云凭据与被动富化目标响应证据（同时严格剥离本机 `.env` 富化 API 密钥与错误回执敏感头），`digest` 默认与 `fxapk-mcp` 仅本地 stdio 只读投影统一收敛脱敏且强制启动期 `--corpus-root` 路径收口（根目录属主与组/全局不可写校验按 `_assert_posix_root_permissions` 仅限 POSIX，Windows 校验本地驱动器、绝对路径与无 UNC/重解析点而不查属主 DACL，硬链接校验作用于普通输入文件），只读复用经独立核验且无 WAL/SHM/journal 旁文件的派生 SQLite 索引并透明回退权威 JSONL。
- 设备命令走 subprocess 列表参数 + 超时。
- 离线复核要求逐输入哈希、新输出目录和有限任务数；DEX/模拟/字段恢复 worker 使用进程树所有权（`core/proctree.py`）、时间、内存和输出限制。`proctree.run_owned`（`_OutputPipes`）将根进程退出与管道 EOF 解耦：先停止整树，再在有界宽限内排空 stdout/stderr（POSIX 非阻塞读），未排空记 `output_drain_unverified`、读异常记 `output_read_failed`、超字节上限记 `output_limit`，避免树外句柄阻塞回收。恢复只读选定页并核对进程启动标识，失败与未绑定状态传到报告，绝不凭恢复成功提升闭环。macOS 无法强制内存限额时不启动 worker；Linux 以随机继承标记清理嵌套 session，不覆盖主动清除环境并脱组的对抗性逃逸。同 UID 进程环境不可读时，只有可证明早于本次启动才跳过，否则记终止未确认并继续清理已知后代。离线接入和重分析子进程关闭 adb 探测；恢复前须准备已有 adb server，避免其作为作业后代被清理。
- 离线大文件解析边界（#252）：普通 PCAP 文件 ≥32 MiB（既有 256 MiB 上限内）与离线 WebContext HAR 合计 ≥16 MiB（HAR 分析器及 `decode_har_evidence`）由受控子进程解析，校验进程所有权、终止、内存限额、输出排空和规范结果字节；失败不交出未核验结果、不回退进程内解析，原因示例包括 `memory_limit_unavailable`（如 macOS 无可强制内存限额，不视为已限额）、`output_drain_unverified`、`cleanup_failed`（超时等其他资源失败另有原因码）。嵌入证据不能选择 worker 启动模块。此为资源隔离，不是通用安全沙箱；小文件和归档成员 PCAP 仍走原进程内路径，不宣称全部抓包路径已隔离。
- 路由拓扑、授权源站确认与运营主体边界：`bgp_topology` 只被动查询固定的 RIPEstat/PeeringDB origin，须两者显式速率策略，按每端点请求与响应字节预算执行，`--offline` 不运行；投影只输出有界整数、布尔、枚举、前缀与规范时间，不提升 `service_operator` 或 closure。授权主动源站核验（`origin-check` / `probe-target`）保留全部 SSRF 守卫（`_ip_is_blocked`、固定公网 IP、禁重定向、响应字节上限与 TLS 校验，直连 IP HTTPS 可按声明的参考业务域名做 SNI/SAN 校验而不关闭 TLS 验证），仅在独立端点上获得多信号印证（正文摘要、非共享 CDN 证书匹配或强特征头/Host 差异）时判 `confirmed` 并回填 `enrichment["origin"]` 重算闭环，单信号为 `candidate_matched`，内容不符为 `mismatch`。`origin_candidate_review` 仅在引用携带与报告 `origin_checks` / `active_observation` 绑定的 `check_id` 或 `observation_sha256` 时投影 `source_binding="report_bound"`，其余自述元数据仍恒为 `no_verifiable_source` / `unverified`；缓存 attribution 中自带的同名块被丢弃并重新投影。`service_operator` 严禁从 RDAP/BGP/托管/CDN/Shodan 推断，仅按优先级采信三类正向核验来源（已哈希绑定调证回执 > 已验证非共享 CDN 的 OV/EV TLS 叶子证书 Subject `O` > 已命中有效 ICP 备案主体）。授权网页采集（`capture-web`）支持显式 `--follow-cross-host` 跟随跨主机跳转，但每一跳均强制校验 HTTP(S) 协议/无内嵌凭据、防循环、DNS 全记录 `_ip_is_blocked` SSRF 防护、固定 IP、`trust_env=False`、禁 Cookie 策略与字节上限。离线厂商调证受理目录（`rules/provider_subpoena_catalog.yaml`）只区分已核验官方参考与未核实线索，不附外部链接。
- 离线调证回执摄入与只读溯源投影：`core/subpoena_return.py`（`fxapk case ingest-return`，限 Linux/Windows）固定父目录句柄并校验本地文件系统边界，独占原子写出新报告，拒绝覆盖、符号链接/重解析点、输入别名及清单原始自述字段（`SELF_ASSERTION_REJECTED`）；本地原件 SHA-256、基线报告绑定、`case_id`、`sample_sha256`、`scope=="case_evidence"` 与链式溯源全部核验通过后，生成规范 `claims_sha256` 封签（`trust_status="hash_bound_verified"`、`claims_bound=True`、`review_only=False`），允许 `confirmed_pending_hops` 驱动下一跳协查函、子回执核销父待办跳并回填经校验的 `resolved_operator`/`resolved_origin`，仅在全链封签核验完结且所有闭环门禁通过时有条件晋升 `partial -> complete`（任何篡改或伪造回执均在读取投影中 fail-closed 回落为 `review_only` / `unverified`）；`fxapk-mcp` 的 `evidenced_actionability`、`subpoena_receipts`、`decode_provenance` 保持 100% 只读脱敏且 `review_only=True` 的有界白名单投影，不暴露任何原始目标、保管编号、路径或加解密密钥/IV/AAD/明文。
- 泄漏扫描 hook + CI（`leak-scan --base origin/master --strict`）：`_PINNED_DOMAIN_FILES` 仅对仓库内两个精确路径（`fxapk/rules/public_suffix_list.dat`、`fxapk/rules/MPL-2.0.txt`）在完整原字节 SHA-256 精确匹配（全树无符号链接、diff 仅限无歧义整文件新增 hunk）时仅放行 `domain` 判据，其余判据（`ip`/`secret`/`person_name`/`contact`/`package`/`exemption`/`bulk_exemption` 等）照常阻断。
- 发布许可与来源证明预检：`tools/verify_release_license.py` 按 PEP 639 校验当前发布范围内全部 8 个发行包（核心与 7 个插件）共 16 份 wheel/sdist 的 `Metadata-Version`（`2.4`/`2.5`/`2.6`）、禁遗留 `License` 字段、精确单条 `License-Expression: MIT` 与 `License-File: LICENSE` 及源码一致的 `LICENSE` 字节；`release.yml`（顶层权限只读）在计划的正式发版中将这 16 份经核验归档与 `SHA256SUMS.txt` 作为 GitHub Release 附件发布，并另行执行 `actions/attest-build-provenance` 生成构建来源证明（非 Release 附件文件），而 PyPI OIDC Trusted Publishing 仍仅上传核心 `dist/` 归档（不含 7 个 `plugin-dist/` 插件包）；`release-evidence-check.yml` 仅作无发布演练与清单回读（覆盖全部 8 包 16 归档与 `SHA256SUMS.txt`），不代表已打标签发布。

## 7. 范围外 / 接受的风险（维护者确认）
- `doctor`/`auto` 修改已授权测试机（部署 frida-server、装 CA、安装样本、脱壳）是设计行为，不算漏洞。
- CLI 参数由分析员控制，视为可信；仅靠恶意 CLI 参数才能触发的问题不算漏洞。
- digest 以外的出口（AGENTS.md §2 列出的 `jsonl`/`diff`/`lead show|restore|replay`/`corpus ...`/`export` CSV/HTML/PDF/文书/`report.json` 等）原样输出高敏值是已记录设计；未声明却泄露的（如密钥进日志、digest 脱敏遗漏声明范围内的类别）仍算问题。
- 未排除 tests/ 或任何插件。

## 8. 开放问题
- 无。

## 2.4 候选不产生证据

- 相似度、网页观察和共享设施不能替代原件哈希、目标 UID 或归属证据。
- 未评估或受限结果保留缺口；运行时修改不能冒充原始运行。
- 复核顺序不改变闭环；MCP 不运行分析、不回读独立台账、不新增采集。
