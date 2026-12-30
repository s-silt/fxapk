# 授权真机验收（手动）

CI 只覆盖合成回归与跨平台单测，不碰设备。本流程补的是真实运行证据，**不进每个 PR**：
只在采集路径（`fxapk/dynamic/`、`doctor`、`capture`、`auto`、`merge`）有改动，或准备发版时手动跑。

## 前置条件（缺一不跑）

- 设备是**专用测试机**，且本次验收已获得对该设备安装样本、部署 frida-server、装抓包 CA 的授权。
  专用测试机身份本身不等于清数据或行为修改授权（见 `AGENTS.md` §1–§2）。
- 测试 APK 是**自有或已授权**的样本，不使用案件检材。记录其 SHA-256。
- 只观察原版运行，不加 `--allow-behavior-modification`；旁路轮不在本验收范围。
- 运行目录在工作树外，产物不提交到仓库。

## 设备环境与两个易混淆点

需要已 root 的 Android 真机或模拟器；纯静态不需要。`fxapk doctor`（授权后）按设备 ABI 与主机 frida 版本部署 frida-server、安装 mitmproxy CA。两个易混淆点：Frida ≥17 的 Java bridge 由宿主应答（doctor 已检测，验收看 capture 报告 `frida_bridges`）；frida-server 能被 `frida-ps` 列出不等于以 root 运行（doctor 按 `/proc/<pid>/status` 判真实 UID）。mitmproxy 安装见 `tools/TOOLCHAIN.md`。

## 固定步骤

在已安装待验版本的环境中执行（`<serial>`、`<apk>`、`<pkg>` 为本次授权的设备和样本）：

```bash
fxapk --version                                   # 1. 记录版本
fxapk doctor --serial <serial> --no-fix           # 2. 只读体检，记录退出码与缺项
fxapk doctor --serial <serial> --profile floor-only --no-fix
fxapk analyze <apk> --offline --out run/static    # 3. 静态基线
fxapk capture <pkg> --serial <serial> --mode floor-only --duration 60 --out run/floor
fxapk capture <pkg> --serial <serial> --duration 60 --out run/full   # 需要 frida 时
fxapk case close run/static/<名>.json --offline    # 4. 闭环判定（离线，不触发第三方查询）
fxapk evidence pack run --out run-evidence.zip     # 5. 归档并校验
fxapk evidence verify run-evidence.zip
```

`doctor` 不加 `--no-fix` 会修改设备；只有在授权覆盖该操作时才去掉。
`capture` 运行期间需要人工操作 App 触发业务请求，操作内容写进记录。

## 更换设备工具时的对照

保持同一设备、原版 APK、初始状态、操作和时长。先记录原组合，再分别只换 adb、只换
scrcpy，最后验证组合。若原环境没有投屏工具，单列缺失对照。分别记录实际解析到的
adb 和 scrcpy 路径与版本，留意 scrcpy 目录可能另带 adb。

- 在授权范围内分别核对 `auto`、`capture`、`analyze --dynamic`、`batch` 和已装插件的
  `ui run-plan`。默认每次动态会话开一个只读窗口，多轮共用，批量按样本回收。
  记录 `--no-mirror`、缺工具、手动关窗和取消的实际结果。核对无输入控制、无音频、
  无录制、不主动亮屏，观察窗口退出不应中断采集。只检查本次启动的进程是否已退出。
- 固定 adb 和投屏组合，再成组验证 Frida。分别记录 CLI、Python 包、frida-tools、
  设备端 frida-server 实际版本，核对 `capture_signals.frida_compatibility` 和各轮回执。
  `matched` 仅说明已核对版本和目标设备。枚举成功不能填补缺失的版本或设备标识。
  另查 bridge、取消、清理、报告合并与同轮同应用双向业务证据。
- 错设备、版本冲突、单向、零业务、归因不唯一、跨轮互补分别核对，冲突可用离线回放。
  版本冲突不抹去同轮已独立归因的双向底层抓包。保留原版与修改运行的标记差异，
  修改运行及严格模式仅回放既有合成记录。主机检查、合成回放与授权设备实测分开签收。
  未实测的组合标为待验，不替换已验动态基线。

## 记录（每次一份，存工作树外）

| 项 | 内容 |
|---|---|
| 日期、操作人 | |
| fxapk 版本 / 提交 | `fxapk --version`、tag 或 commit |
| 主机 | OS、Python、adb、scrcpy、frida CLI、Python frida、frida-tools、tshark 版本 |
| 对照 | 组合、唯一变动项、投屏开关、关窗与取消、进程清理、采集产物差异 |
| 兼容性 | frida-server 实测版本、设备匹配、逐轮版本回执、合并前后证据及限制 |
| 设备 | 型号、Android 版本、ABI、root 方式（序列号脱敏） |
| 样本 | 包名、SHA-256、来源授权 |
| 每步退出码 | doctor / analyze / capture×2 / case close / evidence verify |
| 实际覆盖 | capture 报告的 `status`、`frida_bridges`、PCAP 是否非空、TLS keylog 是否产出、`runtime_observed` 端点数 |
| 闭环 | `report.meta.closure.status` 与 `gaps` 原文 |
| 未验证项 | 本次没跑到的模式或 hook 族、失败但未排查的步骤 |
| 产物 | 归档文件名与 `archive_sha256` |

结果按原样记录：`capture status=done` 只说明采集流程跑完，不代表抓到了业务流量；
`partial`/`failed` 不改写成通过。本流程通过也不等于案件证据闭环。
