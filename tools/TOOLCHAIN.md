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

mitmproxy 12.2.3 应安装在独立的 Python 3.12+ 环境，并在下面的配置中显式映射
`mitmdump`、`mitmproxy` 与 `mitmweb`。在 Python 3.12 上，其 typing-extensions 上限与较新的
Pydantic 冲突；不要降级项目的其他依赖来强行共用环境。两个环境都应执行 `pip check`。
核心静态分析仍支持项目元数据声明的 Python 版本。

离线复核使用同一解释器安装 `python -m pip install "fxapk[review]"`（源码树用 `-e ".[review]"），提供 pyelftools、Capstone 5、cryptography 与 Unicorn 2。该 extra 不安装 fxfetch、JADX、adb 或 Frida。`intake-fetch --fxfetch <绝对路径>` 接兼容的独立 CLI，可用 `--fxapk` 固定分析入口；DEX/JADX 验证沿用下面的 JADX 映射。`recover-runtime` 的 `proc_mem` 后端需要 adb/root，`frida` 后端还需匹配的 Frida；不会自行部署或启动它们。依赖缺失须看逐任务回执，`selfcheck` 不是所有离线复核任务的验收。详见 [恢复链](../RECOVERY-PIPELINE.md)。 macOS 的强制内存限额阶段明确不支持；Linux 的 JVM 必须能在地址空间限额内启动，否则保留 JADX 缺口。默认分析入口绑定当前解释器，离线子进程禁用 adb 探测；恢复前准备已有 adb server。

```powershell
py -3.12 -m venv .venv/toolchain/mitmproxy-env
.venv/toolchain/mitmproxy-env/Scripts/python.exe -m pip install mitmproxy==12.2.3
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

整合环境记录的原生工具版本为 JADX 1.5.6、Apktool 3.0.3、Android Platform-Tools 37.0.1
与 Wireshark/TShark 4.6.8（稳定分支，非 4.7 开发分支）。这是当时的版本目标，不是最新版本
推荐，也不证明真机兼容或本机实际安装状态。请从各工具官方来源下载，核对官方校验和，
在本地记录精确路径与哈希。Apktool 是辅助人工工具；fxapk 当前重打包使用 ZIP 替换和 SDK 签名工具。

上游 JADX v1.5.7（发布于 2026-11-18，https://github.com/skylot/jadx/releases）
是更新随附 Java 的安全版本；独立安装的系统 Java 仍需单独维护。fxapk 记录的基线仍为
JADX 1.5.6。两版已用合成 APK 做过小范围对照，不代表已完成升级验收。若 JADX 报告
无法从 APK 读取某个 DEX 条目，即使退出码为 0，fxapk 也会保留已提取的发现、将 Java 覆盖标为部分，并且不为本轮发布或复用索引。旧索引不改写，不能替代本轮核验。

设备端 frida-server 应与主机 Frida 版本匹配，并在获授权的测试设备上确认 root、枚举、
native attach 和 Java bridge。安装工具不应顺带升级另一台设备或替换其系统 tcpdump；
主机版本检查不等于动态稳定性测试。

工具升级后执行相关单元测试、lint、类型检查与完整测试，再以合成 APK 和受控本地 HTTP
交换验证集成。明确记录跳过的集成检查，保留既有证据与索引；升级不会追溯性地重新验证旧结果。
