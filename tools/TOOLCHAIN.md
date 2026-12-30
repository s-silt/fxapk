# 可复现的分析工具链

**中文** · [English](TOOLCHAIN.en.md)

## 核对当前入口与依赖

在同一个终端分别运行 `python -m fxapk.cli --version-verbose` 和 `fxapk --version-verbose`。
对照 `import_path`、`distribution_location`、`git_head`、源码和实际版本，确认读到预期工作树。
`environment` 标明当前解释器的环境类型，`active_venv` 比较激活目录与解释器前缀。
`launcher=environment` 表示 PATH 命中当前解释器的脚本目录，`launcher=path` 表示命中其他目录。
`entrypoint_check=conflict` 时先确认命令来自哪个环境。检查只比较目录，未启动 PATH 中的程序。
`environment_distribution` 独立读取当前环境的安装记录，能显示被源码目录中元数据遮住的旧版本。
`environment_check` 与 `entrypoint_check` 是附加诊断，原版本一致性和退出码规则不变。

`fxapk selfcheck --offline` 的 `jadx` 项给出解析来源。显式配置有效为 `configured`，失效为
`invalid_config`，失效时不回退。未配置时按原顺序查找 PATH，再查 addon。PATH 命中当前
脚本目录显示 `environment`，其余显示 `path`。插件包显示 `addon`，未找到显示 `missing`。
路径检查本身发生异常时显示 `error`，保留其他组件的检查结果。
该检查不启动 JADX、设备或联网探测，不证明反编译成功。Python extra 仍单独列出。
本地诊断包含路径，对外分享前只摘录版本、来源类别和检查状态。新报告的
`meta.dependency_versions` 增记已安装的可选分析依赖和传输依赖版本，不写入本机路径，不回填旧报告。

## 安装工具

使用运行 fxapk 的同一个 Python 解释器安装其 Python 工具：

```powershell
.venv\Scripts\python.exe -m pip install -r tools/toolchain-requirements.txt
.venv\Scripts\python.exe -m pip check
.venv\Scripts\fxapk.exe doctor --no-fix --serial <your-test-device>
```

将 [mitmproxy 12.3.2](https://pypi.org/project/mitmproxy/12.3.2/) 装在独立的 Python 3.12+ 环境，
显式映射同一环境的 `mitmdump`、`mitmproxy` 与 `mitmweb`。核心取证锁和代理使用不同的
cryptography 版本。保留核心依赖，在两个环境分别执行 `python -m pip check`。
核心静态分析仍支持项目元数据声明的 Python 版本。

源码模式下，显式指定虚拟环境的 `mitmdump` 时，fxapk 用同目录的 Python 只读解析已保存的会话。
请只选择可信的工具环境。解释器缺失时查看 `capture_signals.mitm_reader`，错误配置不会借用
PATH 的同名程序。读取限时 60 秒，输出上限 64 MiB，每个原始请求体、响应体各传输前 1 MiB，
原有正文解码和报告限制继续生效。超限或解析中断会记录缺口并保留已读出的完整流记录。
未指定虚拟环境时，仍使用原有的进程内读取方式。离线复核可用
`mitmdump -n -r synthetic.mitm -w exported.mitm`，无需开启监听。

离线复核使用同一解释器安装 `python -m pip install "fxapk[review]"`（源码树用 `-e ".[review]"），提供 pyelftools、Capstone 5、cryptography 与 Unicorn 2。该 extra 不安装 fxfetch、JADX、adb 或 Frida。`intake-fetch --fxfetch <绝对路径>` 接兼容的独立 CLI，可用 `--fxapk` 固定分析入口；DEX/JADX 验证沿用下面的 JADX 映射。`recover-runtime` 的 `proc_mem` 后端需要 adb/root，`frida` 后端还需匹配的 Frida；不会自行部署或启动它们。依赖缺失须看逐任务回执，`selfcheck` 不是所有离线复核任务的验收。详见 [恢复链](../RECOVERY-PIPELINE.md)。 macOS 的强制内存限额阶段明确不支持；Linux 的 JVM 必须能在地址空间限额内启动，否则保留 JADX 缺口。默认分析入口绑定当前解释器，离线子进程禁用 adb 探测；恢复前准备已有 adb server。

```powershell
py -3.12 -m venv .venv/toolchain/mitmproxy-env
.venv/toolchain/mitmproxy-env/Scripts/python.exe -m pip install mitmproxy==12.3.2
.venv/toolchain/mitmproxy-env/Scripts/python.exe -m pip check
```

示例使用 Windows Python launcher 明确选择 Python 3.12；没有该工具时，指定已安装的
Python 3.12+ 解释器的绝对路径，不要用项目的 Python 3.11 解释器创建这个工具环境。

Frida 和 mitmproxy 控制台脚本优先从当前解释器的 scripts 目录解析，再回退到 PATH。
回退可能选中其他安装；需要固定版本时使用显式映射。冻结应用的分派方式保持原样。

为独立安装的原生工具，在 `sys.prefix` 下创建 `fxapk-tools.json`
（通常为 `.venv/fxapk-tools.json`），格式如下：

```json
{
  "schema": 1,
  "tools": {
    "jadx": "C:/analysis-tools/jadx/bin/jadx.bat",
    "apktool": "C:/analysis-tools/apktool/apktool.bat",
    "adb": "C:/analysis-tools/platform-tools/adb.exe",
    "tshark": "C:/analysis-tools/wireshark/tshark.exe",
    "mitmdump": "C:/analysis-tools/mitmproxy-env/Scripts/mitmdump.exe",
    "mitmproxy": "C:/analysis-tools/mitmproxy-env/Scripts/mitmproxy.exe",
    "mitmweb": "C:/analysis-tools/mitmproxy-env/Scripts/mitmweb.exe"
  }
}
```

将示例替换为本机工具的绝对可执行文件路径。`FXAPK_TOOLCHAIN_FILE` 可选择其他配置文件。
显式选择的工具缺失、JSON 无效或 schema 不受支持时拒绝该选择并记录警告，
不会静默回退到其他版本；未列出的工具保持正常发现逻辑。没有显式选择时仍可使用 JADX addon 回退。
该文件是本机配置，不应提交或作为另一台电脑的配置分发，也不要求永久修改 PATH。

`fxapk-tools.json` 属于由本机管理员维护的可信执行配置；Windows `.bat` 工具会经过命令解释器。
手动在 PowerShell 运行 `. ./tools/Use-Toolchain.ps1` 可在当前会话选择同一组工具：
脚本先检查所有已配置工具，全部就绪后才修改会话 PATH。直接运行项目 Python 已使用 fxapk
内部的选择逻辑；仅需执行裸 `jadx` 等命令时才需要点入脚本。该脚本要求所有列出的工具可用，
不支持 fxapk 内部的 JADX addon 回退。

离线验证基线为 Wireshark/TShark 4.6.11（见 Wireshark 官方发行说明）
与 [JADX 1.5.7](https://github.com/skylot/jadx/releases)。下载官方发行包，
核对签名或发布哈希，单独记录路径和 SHA-256。Apktool 3.0.3 和 Android Platform-Tools 37.0.1
沿用原目标。Apktool 供人工使用，当前重打包使用 ZIP 替换和 SDK 签名工具。

TShark 与 4.6.8、4.6.9 用合成抓包对照，5.x 未纳入。明文 HTTP 解析按输入分别记录
`capture_signals.tshark_http`，列出退出码、请求数和缺口。时间取自 `frame.time_epoch`。
缺字段或非零退出时仍保留可信部分，不把空抓包、工具缺失和失败混作一种结果。

JADX 对照使用 1.5.6 和 1.5.7 CLI。独立 Java 运行时和编译器都使用 [Temurin 21](https://github.com/adoptium/temurin21-binaries/releases)，
分别核对 `java -version` 和 `javac -version`。将 `JAVA_HOME` 指向完整 JDK，以便运行
`JadxMethodReview.java`。只升级 CLI 不会更新系统 Java。不同 CLI 版本使用不同索引键。
即使退出码为 0，只要日志报告 DEX 条目不可读，仍保留发现、标为部分覆盖并停用本轮索引。
超时、非零退出、源码截断等不完整结果不能复用或覆盖完整索引。离线合成样本不证明真机兼容。

取证锁和 Flutter 插件均固定 pyelftools 0.33。复现 0.32 环境时请配套使用旧锁和旧插件。
核心命令仍可单独安装。离线 ELF 复核只报告静态文件覆盖，超出文件的地址不能当作文件证据。
对照时保留输入和任务回执的 SHA-256，分别记录 ELF 位数、字节序、程序段、文件偏移、
虚拟地址和受限原因。比较同一夹具的完整结果，单独检查截断、损坏、预算耗尽与依赖缺失。

Androguard 保持 `>=4.1,<5`，锁定 4.1.4。下次主版本迁移用同一 APK 分别填表，空白表示未测。
保存两套运行环境与输入 SHA-256，逐项解释新增、丢失和坐标变化。

| 观察项 | 比对内容 | 4.1.4 | 候选版本 | 差异与复验 |
|---|---|---|---|---|
| Manifest | 包名、权限、组件、导出状态 | | | |
| AXML | 命名空间、属性值、解析失败与资源引用 | | | |
| DEX | 各 DEX 的类和方法签名、文件序号、失败分片 | | | |
| 字符串 | 原文、编码、重复出现位置和来源 DEX | | | |

Capstone 5.0.9 与 Unicorn 2.1.4 保持原锁，分别核验解码和隔离执行，解析器对照不证明执行覆盖。

可选 `jadx` extra 的 Java AST 后端锁定 tree-sitter 0.27.0、tree-sitter-java 0.23.5。
升级对照覆盖绑定 0.25.2、0.26.0、0.26.1、0.27.0。默认正则路径保持不变，显式请求
AST 后通过 `structure_backend` 和 `structure_backend_reason` 区分实际解析、全局和逐文件回退。

设备工具候选为 Platform-Tools 37.0.3、scrcpy 5.2，以及独立环境中的 Frida 17.32.3、
frida-tools 14.13.2 和 frida-dexdump 2.0.1。主机对照不改变 `toolchain-requirements.txt`。
切换前按[设备验收](../DEVICE-ACCEPTANCE.md)分项复核，显式选择 adb 可避免误用投屏包自带的版本。

设备端 frida-server 应与主机 Frida 版本匹配，并在获授权的测试设备上确认 root、枚举、
native attach 和 Java bridge。安装工具不应顺带升级另一台设备或替换其系统 tcpdump；
主机版本检查不等于动态稳定性测试。

工具升级后执行相关单元测试、lint、类型检查与完整测试，再以合成 APK 和受控本地 HTTP
交换验证集成。明确记录跳过的集成检查，保留既有证据与索引；升级不会追溯性地重新验证旧结果。
