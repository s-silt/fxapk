# 封板核对：主线交付，不发布

这是一张核对清单，不是通过回执，也不是发布公告。

## 默认命令契约

- `analyze` 默认可联网富化；要求断网时显式传 `--offline`。常规被动静态且输出 JSON 时，在线和离线默认均在本地独占写出摘要、核验清单和合格文书草稿，不覆盖、不发送。`--no-companion` 关闭伴生产物；不与 `--with-offline-artifacts` 同用。
- `analyze --hermes auto|off|required` 默认 `auto`（已装 `fxapk-hermes` 且在 Android APK、Split `.xapk`/`.apks` 或 iOS `.ipa` 检测到 HBC 字节码时经离线 `python -I` 子进程静态解析，兼容默认 `--online` 但不触发自动联网富化；`auto` 与 `batch`（逐个调用 `auto.run`）的静态阶段与脱壳重分析固定 `auto`，`analyze --dynamic` 的静态阶段与脱壳重分析沿用同一 `--hermes` 取值；传 `--hermes off` 关闭；缺插件时 `auto` 降级，`required` 保留报告并以退出码 4 结束）。静态线索（`derived-hermes`，`runtime_observed=false`）严格隔离于直接证据，不是运行时或闭环证据。
- `digest` 默认限范围脱敏。`case provider-plan` 只离线准备核验清单，默认省略原值、不发送。两者均不保证可以直接外发，也不提升归属结论。

入口：[使用指南](../../USAGE.md) · [CLI 实现](../../fxapk/cli.py) · [provider-plan 入口](../../fxapk/commands/case.py)

## 本地无发布演练

1. 锁定候选提交；在独立目录构建核心与七个插件，各一份 wheel、一份源码归档。
2. 核验 16 份归档的许可和逐项 SHA-256；连同 **`SHA256SUMS.txt` 共 17 项**。构建核验清单单独留存，不计入 17 项。
3. 在隔离环境使用同一批本地 wheel 验证安装与插件注册。演练不打标签、不创建 GitHub Release、不上传 PyPI。

事实源：[发行包与附件核验](../../tools/release_preflight.py) · [许可校验](../../tools/verify_release_license.py) · [发布证据约定](../../.github/RELEASE-EVIDENCE.md)。历史版本文字见 [CHANGELOG](../../CHANGELOG.md)，不要据此推算当前件数。

## 结论分开记录

提交门禁、合成四联基准、本机隔离盲测和本地打包，各记候选提交与独立结果。合成召回不代表真实召回；无盲测回执不能写成功；本地包齐不代表已经发布。公开只保留脱敏汇总。
