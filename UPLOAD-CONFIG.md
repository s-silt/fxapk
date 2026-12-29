# 上传地址配置核查

此功能在 fxapk v2.10.0 上新增，适用于单个 APK 或 IPA。安装包中的候选地址、请求代码引用、已有日志中的连接尝试分开保存。没有服务器收件记录或请求正文时，不能据此确认上传内容、送达情况或运营者身份。

## 使用

需要 iOS 初始化观察时，在项目虚拟环境安装已有的 review 可选依赖。专项命令始终离线。它使用 fxapk 的原件解析器核对样本指纹，跳过 JADX、设备和归属查询。输出文件必须是新文件，父目录需要存在。省略 `--output` 时输出 JSON。

```console
python -m pip install -e ".[review]"
fxapk upload-config sample.apk --output android.json
fxapk upload-config sample.ipa --peer other.ipa --output ios.json
fxapk upload-config sample.apk --trace observation --vdex snapshot.vdex --output checked.json
```

需在原分析报告中展示时使用以下命令。普通分析默认对已绑定原件、含可检查资源或原生库的单个 APK / IPA 自动运行。`--upload-config` 显式核查并允许提供对照包、观察记录，`--no-upload-config` 关闭此阶段。可在报告 JSON 的 `meta.upload_config`、HTML 的“上传地址配置核查”以及紧凑摘要的 `upload_config` 中查看。常规分析自身的联网开关仍由 `--offline` 控制。核查命中的候选地址会作为静态端点（`source="upload-config"`）并入常规端点去重、被动联网富化、五层归属与线索链；它们仍属静态候选，不视作运行时实连或闭环直接接触证据。示例保留默认配套输出。遇到仅大小写不同的草稿文件名，程序追加序号并分别写入索引。若明确只要主报告，可另加 `--no-companion`。需要摘要时，可对生成的主报告执行 `fxapk digest`。

```console
fxapk analyze sample.apk --offline --out report-auto
fxapk analyze sample.ipa --offline --upload-config --upload-peer other.ipa --out report-ios
fxapk analyze sample.apk --offline --upload-config --upload-trace observation --upload-vdex snapshot.vdex --out report-android
fxapk digest report-android/sample.json
```

## 主流程与程序接口

`pipeline.run` 在 Hermes 后运行 `upload_config` 阶段。普通 CLI 和调用同一流水线的程序共享这一阶段。自动模式跳过没有适用资源的样本、分包及不支持的平台。阶段记录表明调度运行过，只有出现专项回执才说明实际尝试了核查。不为批次跨样本继承日志。独立命令调用相同的离线核查引擎。

```python
from fxapk.core.apk import load_sample
from fxapk.core.models import AnalysisConfig
from fxapk.core.pipeline import run

config = AnalysisConfig(online=False, upload_config=True, upload_peer="peer.ipa")
context = load_sample("sample.ipa", config)
report = run(context, config)
receipt = report.meta.get("upload_config")
```

程序接口的 `upload_config` 为 `None` 时自动选择，为 `True` 时明确启用，为 `False` 时关闭。附件参数 `upload_peer`、`upload_trace`、`upload_vdex` 使用本地路径字符串，交给主进程核查。解析器不能从样本注入附件路径。

发现钱包相关线索时，技术发现中增加一条低置信度的 `UPLOAD_CONFIG_CANDIDATE`，按索引指向具体证据；同时所有命中的候选地址会进入 `endpoints`、`leads` 及常规被动富化与归属流程。记录检查范围、未完成原因和超大资源数。配置或原生库覆盖不足会反馈到相关可见性和分析状态。错配日志不会提高静态证据等级。原件变更时一并撤回相关结果、由专项产出的端点与线索。摘要和 HTML 重读报告时先核对平台、样本指纹及记录内部一致性，校验失败时隐藏地址和事件。

## 如何读结果

| 字段 | 含义 |
| --- | --- |
| `sample_sha256` | 专项读取的原件与主解析器接受的内容一致。对照包另记哈希。 |
| `unique_ips` | 候选中的 IP 字面值。保留域名，不做 DNS 查询。只有 IP 时不推定协议或端口。 |
| `targets` | 每项保留用途线索、主机、端口、路径、来源成员和哈希。同一 IP 的多个位置或多种用途分项列出。 |
| `libraries[].reads`、`documents` | 初始化时读取的资源和先后顺序、JSON 字段数量及访问位置。相邻读取仅供核查字段来源。 |
| `libraries[].initializer_runs` | 每个入口的起点、实际启动、正常返回、停止原因和位置。读取、文档和目标索引从 0 开始。重复写入由 `additional_writes` 单独绑定。 |
| `initializer_runs[].static_scan` | 对入口附近的有界指令窗口做独立静态检查。引用只表示代码线索，不能当作实际读取或正常返回。 |
| `text_resources` | 属性文件和独立网址文本的成员哈希、读取字节、续行、字段及网址数。原始属性值不进入这份清单。 |
| `large_images` | Mach-O 结构、架构、节数、依赖数、筛查字节、网址与 IPv4 字面量数量。仅直接赋值给受支持钱包上传字段的地址进入候选。 |
| `request_reference` | 地址加载和调用位置、请求构造函数中的选择子引用、可选的附近渠道标记。均为静态指令线索。 |
| `comparison` | 按解压后的成员内容做 SHA-256 比较。单边文件分别计数，最多列出 32 个同名差异项。对照包不提供本包的地址。 |
| `trace.events` | 输入日志中匹配的连接尝试。行号从 1 开始，`matches` 是从 0 开始的目标索引。未记录方法时保留空值。 |
| `vdex.matches` | `sha256` 表示整段一致，`header_only` 只表示签名及表项数量一致。 |
| `gaps` | 未支持、资源上限、证据错配或观察不完整的原因。 |

`hit` 表示支持范围内有候选。 `no_match` 表示在支持范围内未匹配。 `partial` 表示覆盖不完整，可同时存在有效候选。 `failed` 表示专项失败。专项命令解析失败返回 2，写入失败返回 1，默认保留部分结果并返回 0。开启 `--strict` 后部分结果写出并返回 3。完整分析沿用 analyze 的退出码规则。

macOS 等无法强制执行子进程内存上限的平台不支持本专项。`upload-config` 返回 `unsupported`，在 `gaps` 中记录 `platform_memory_limit_unavailable`，无论是否开启 `--strict` 都退出 2。`analyze` 自动核查时将该项记为 `skipped`，不影响其他分析器的执行状态。显式指定 `--upload-config` 时，该项按执行错误计入整体状态。

## 覆盖范围

- **通用配置**支持无扩展名资源、常见配置扩展名中的 JSON、plist、简单双列属性、纯文本 Android 字符串 XML 及单层 Base64 或十六进制编码。要求字段或上层对象具备上传语义。只保留受限的地址字段，省略查询串、片段和疑似敏感路径，拒绝带用户信息的 URL。成员名、IP 及路径仍可能涉及案情，结果应按受控材料管理。
- **Android**检查 DEX 方法声明和 ELF 中地址周围的请求方式、正文写入及钱包相关标记。每侧最多 2048 字节，存在多个 URL 时不自动选取。相邻字符串及同名方法均无法单独证明调用关系。
- **iOS** 对主程序直接引用并有可识别上传符号的未加密 ARM64 动态库，在受限子进程内按初始化表顺序逐项观察。支持指针表与偏移表。每库最多观察 8 个入口，共享 30 秒时间预算。仅当前一项正常返回时保留客体状态。失败后使用独立客体继续，不能据此恢复真实启动顺序中的全部效果。未建模的对象和系统服务保留停止原因。不运行真实应用或外部服务。该能力不保证任意脱壳或解密。
- **资源边界** 单包上限 512 MiB，最多 30,000 个成员，一轮读取预算 384 MiB。普通配置上限 512 KiB。超限的 iOS Mach-O 候选独立检查，每个最多 128 MiB、最多 48 个映像，仍计入全包预算。专项最多保留 128 项候选，观察 4 个匹配库，进程上限 85 秒。缺依赖、超限或检查不完整均有状态记录。

## JADX 分批扫描

主流程对反编译产物按稳定的相对路径排序，每批 12,000 个文件。总文件预算 48,000，最多枚举 250,000 个路径，读取总预算 512 MiB，单文件最多 8 MiB。`meta.jadx_receipt.scan` 将枚举、选择、读取、非空处理、异常、截断与实际字节分别记录，`batches` 保存各批统计。文件读完不代表上游反编译器正常退出。

可选结构索引和主扫描分别记账。命中部分索引时保留部分覆盖。独立的可选全文快照仍保留原来的文件数和字节上限，主扫描不依赖保存全文副本。

### 非零退出后的指令补查

常规 JADX 的退出状态和可见范围保持独立。若进程非零退出、输入与执行边界可核对，且产物中有可定位的未还原方法，主分析最多再启动一次该工具的 fallback 模式。按原件和额外 DEX 的顺序及内容校验输入，独立限制时间与读取预算。首跑的工具错误数、源码错误标记数、未还原方法数含义不同。

在 `meta.jadx_receipt` 中，`runs` 保存首轮记录，`scan.decompilation_diagnostics` 汇总错误标记与未还原方法，`supplement` 单列补充进程、被选文件、实际读取、匹配、未匹配和指令行数。只对有唯一身份依据且确有指令体的方法执行补充提取。冲突、缺失或预算不足保留缺口。摘要的 `visibility.java_recovery` 与 HTML 采用同一套检查，补充成功不提升原始 Java 完整性。

### 离线初始化的返回依据

观察器读取映像内直接继承 NSObject 的类、方法表和实例大小，在受控 ARM64 环境执行能核验的本地方法和一次性回调。文件查找仅限已经绑定的包内资源，属性列表只保留文件指纹、查询位置和计数。不会申请后台任务、替换系统方法、发起外部请求或把客体日志正文写入报告。

新回执标记 `return_check=arm64-control-flow/1`。每个入口分别记录 `guest_method_count`、`once_completed`、中断位置和原因。只有栈和返回寄存器符合预期、没有悬而未决的回调、末端指令属于入口范围，且观察到 RET 或受支持的直接尾调用时才计入返回。尾调用还须核对导入桩、绑定槽和已执行的服务。仅跳到停止地址无法通过。缺少应用生命周期或运行时注册服务时，`runtime_boundary` 标明原因。

摘要的 `initializers_return_verified` 仅统计带返回依据的新记录。旧记录保留原计数，不能补推其返回路径。离线模型中的返回也不能证明真实设备执行过该路径。

### Windows 原生执行边界

Windows 直接调用离线 ARM64 复核接口也通过受控子进程执行，保留输出、退出码、超时和进程树状态。清单入口原有的子进程直接运行同一执行器，避免再次派发。原生库的首次内存提交仍可能触发调试事件。隔离只限制故障影响，不能据此判断原生库内部已不再产生异常。

## Android 历史事件输入

从同一观察窗口提供四个文件，不能混合样本。时间字段采用带时区的 ISO 8601。日志只用于与原件候选相互核对。缺少证据时仍可单独分析原件。

| 文件 | 必需内容 |
| --- | --- |
| `log.json` | `sha256, app_proc, uid, pid, end_pid, process_start, start, end` |
| `runtime-check.json` | `sample_sha, pid, end_pid, process_ticks, start, end, libs`，每个库记录有 `sha`。提供 VDEX 时还需要 `vdex_memory_sha256`。 |
| `confirm.json` | `sha, pid, pid_end, process_start, tap_start, tap_end` 和为真的 `vector_match` |
| `connections.jsonl` | `observer_ready` 含 PID。随后按行核对 `url_open`、可选的 `request_method` 和 `connect`。事件有 `kind, host_time, tid, ms, peer`，另按类型提供 `proto, matched_path, method, port`。 |

必须满足样本、包名、进程、观察窗口和加载库哈希约束。只接受动作结束后、同线程及同一主机的匹配事件。设备时间差最大 1500 毫秒，采集时间差最大 3 秒。`method_line` 指向支持请求方法的唯一记录。`dex_matches` 只收录与对应原生库标记、DEX 方法和调用帧相互吻合的目标索引，空列表仅表示连接目的地匹配。既有日志由调用人提供，程序检查内部一致性，无法独立认证采集来源。不会读取用户钱包、发送请求或验证服务端。

## 中断入口、原始方法和引擎选择

离线初始化中遇到真实应用状态或外部方法注册服务时保留中断。每个入口的 `boundary_observation` 记录实际观察到的基本块、调用位置和可核对的条件分支。`boundary_review` 单独核查中断所在函数。后续指令范围为左闭右开，按调用之后的顺序位置和函数内分支静态计算，不能证明调用会返回。静态注册引用、地址引用和计时器调用均不能算作实际执行。函数边界缺失、间接跳转、无法解析的目标和预算限制保留为缺口。

若补充指令仍有未能唯一绑定的方法，程序会尝试从已校验的相同输入用完整类名和签名核查 DEX 定义、代码区及指令。结果见 `meta.jadx_receipt.supplement.dex_review`。每条记录给出 DEX 序号、各项摘要、代码偏移及长度。重合的方法只计一次。`remaining_unverified_methods` 只描述这批缺失方法的指令核对余量。

具备可识别的单 JAR 版 JADX、JDK 17 或以上和可用编译器时，对最多 64 个经 DEX 唯一核对的方法使用本地 JADX API。SIMPLE 和 RESTRUCTURE 各有独立的 100 秒上限。临时方法体每个最多 128 KiB，每轮合计 2 MiB。逐个核对方法签名、原始偏移和输出摘要，保留各自退出码和警告。只有工具正常结束且输入及输出一致的方法体才会进入扫描。`method_review` 保存元数据，不保留源码正文。缺少相应工具、子进程中断、超限、结构化失败都不会改变原始反编译结论。简化表示可以带跳转，不等于完整 Java 源码。

### 方法控制流和派生文本

常规分析自动从原始 DEX 的 code_item 复算控制流。每方法最多 8192 个 16 位单元、256 个异常保护区间和 512 个处理分支，累计 32768 个单元。记录指令、跳转、普通块、按保护边界细分的块及异常类型摘要。越界、损坏、无法支持的指令或预算不足都会留下缺口。原件、方法签名、偏移和图摘要需一致。摘要页只提供受限预览，逐指令和异常表见 `dex_review.records[].control_flow`。

原始定点结构化反编译不完整时，若当前环境装有已校验的 dex-tools 2.4.35，主流程会自动尝试将目标类转换为 JVM 字节码，再由 JADX 读取。先安装本项目，在其虚拟环境执行 `python -I -B tools/install_dex2jar.py --source <dex-tools解压目录>`。只读取目标类，不运行样本代码。结果在 `method_review.derived`，工具退出、记录数、语法、异常结构和实际扫描分别核验。含语法错误、finally、异常区间数或处理器数不一致等情况不进入派生扫描。带跳转和警告的文本仍可能有语义偏差。派生结果不扣减原始未还原数，不作为完整源码。专项配置命令仍按原范围跳过 JADX。

### 初始化边界和引擎

对于受支持的 iOS 初始化中断，核对停止位置、真实观测到的分支与寄存器、静态指令和导入槽。参数匹配仅说明调用前状态，不能代替外部框架执行或注册成功。详见 `boundary_arguments` 与 `boundary_review.argument_binding`。

Windows x64 在安装修复库后，普通命令默认选择当前虚拟环境中经当前用户校验的预提交内存构建。安装项目和 review 依赖后，以同一用户执行 `python -I -B tools/build_unicorn_windows.py --source <官方unicorn-2.1.4.tar.gz> --output <新目录> --cmake <cmake.exe绝对路径> --install`，也可使用 `--install-dll <已核验的DLL> --sha256 <可信摘要>` 安装已有构建。无需另一个启动器。加载器复查文件、加载路径、版本和活动缓存，仅在验证实际提交了 32 MiB 缓存时回执才标记 `engine_runtime.tcg_precommit_verified`。未安装时使用标准依赖，受损登记或显式选择失败会记录缺口。保留成对的 `FXAPK_UNICORN_DLL` 和 `FXAPK_UNICORN_SHA256` 显式配置。仅做标准版对照时可在独立进程设置 `FXAPK_UNICORN_MODE=standard`。

## 跳过、部分覆盖和复核

单个移动应用未执行专项时，`meta.upload_config_skip_reason` 标明用户关闭或样本不适用、未绑定。摘要对应 `skipped`。阶段调度记录的 `ran` 只说明调度成功。专项实际执行情况见 `analyzer_status` 和 `meta.upload_config`。关闭专项不会禁用原来的解析器。

支持带续行和转义的 Java 属性文件、简单 INI 命名节和引用文本识别。字段不跨节拼接。普通文档中单独出现的网址不识别为上传地址。未能按支持格式处理的超限成员计入 `large_resources_excluded`，已提取的候选仍保留。旧报告缺失初始化证据、偏移冲突或哈希错配时，投影会隐藏不可信地址。运行时 DEX 按包内成员取最强匹配，原始回执保留所有偏移。

专项回归可执行 `python -m pytest -q tests/test_upload_config.py tests/test_upload_evidence.py tests/test_upload_projection.py tests/test_upload_pipeline.py tests/test_upload_integrity.py tests/test_upload_resources.py tests/test_upload_initializers.py tests/test_jadx_batched_scan.py`。随附测试使用合成数据。
