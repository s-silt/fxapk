# 开发约定与流程

[返回项目首页](README.md) · [AI 操作指南](AGENTS.md)

底线规则在 [AGENTS.md](AGENTS.md) 的「开发约定」一节（三关、类型与测试约定、串并行逐字节一致、合并纪律）；在本仓库写代码的智能体只自动读取那一份。本文放其余开发流程细节，新增的开发流程说明写在这里，不写回 AGENTS.md。

## 文档分工

- `AGENTS.md` 只放行为规则和入口，落盘不超过 16,384 字节，只在行为规则变化时修改。智能体读取项目规则有字节上限（Codex 的 `project_doc_max_bytes` 为 32,768，Devin 为 16,384），超出的部分会被直接截掉。
- 命令参数、限额、退出码与插件细节写进 [USAGE.md](USAGE.md)、[ARCHITECTURE.md](ARCHITECTURE.md)、[SECURITY_MODEL.md](SECURITY_MODEL.md)、[INVARIANTS.md](INVARIANTS.md)、[COMPANION-TOOLS.md](COMPANION-TOOLS.md) 与各插件 README；开发流程细节写进本文。

## 环境准备

```bash
pip install -e .                       # Python >= 3.11
cp .env.example .env                   # 本地密钥，绝不入库
fxapk selfcheck --offline              # 仅查本机工具路径与静态 extra/插件元数据，跳过出网与 adb 设备探测（--no-probe 同效）
git config core.hooksPath .githooks    # 提交前泄漏扫描，改代码必开
```

未装时用 `python -m fxapk.cli <cmd>` 等价调用。

## 本地检查与编码约定

复核页的来源检索和打印恢复测试需本机有 Chrome、Edge 或 Chromium。测试沿用 PDF 导出的浏览器查找路径，在临时用户目录中无头打开合成的本地 HTML。未找到浏览器或未取得交互结果时，测试会失败。

下面四条是原约定连同细则；每条的底线部分与 `AGENTS.md` 相同，改动时两处同步。

- 文档/指令变更只做格式、引用、契约与泄漏检查；代码行为变更必过本地三关：`python -m ruff check fxapk tests` + `python -m pyright fxapk` + `python -m pytest -q`（`dev` extra 包含 `hypothesis` 与 `z3-solver`，用于确定性属性测试与 Z3 不变量交叉校验；CI 另有锁定的 Linux 进程所有权回归检查）。`-m "not slow"` 排除需要 `FXAPK_TEST_APK` 的真 spawn 等价测试。
- Python type hints；pytest，不用 unittest。富化器继承 `BaseEnricher`，失败返回 `EnrichmentResult(ok=False)`，不裸 except、不吞 log（只含 pass/continue/break 的 except 由 `tests/contracts/test_silent_except_baseline.py` 按基线拦截新增）。
- 分析器并行（`core/pipeline.py` + `snapshot.py`）守「串行 == 并行 逐字节一致」；set 派生顺序显式排序。逃生开关：`FXAPK_NO_PARALLEL=1`、`FXAPK_MAX_WORKERS=N`、`FXAPK_WORKER_BASE_MB`、`FXAPK_MEM_SAFETY`。
- 合并前等 CI 绿（`gh run watch <id> --exit-status`）；不 `--no-verify`，不 force push master；未经指示不主动 commit。

## 复发规则

`tests/contracts/test_recurrence_rules.py` 按基线拦截五种在修复历史里反复出现的写法。规则实现在 `tests/contracts/recurrence_rules.py`，只看语法形态，不做数据流分析。

| 规则 | 拦什么 | 范围 | 改法 |
|---|---|---|---|
| `silent_limit_exit` | 循环里因限额常量 `break` / `continue`，分支内除了日志什么都没记 | `fxapk/analyzers/` | 先计数或置位，并写进该分析器的覆盖缺口键 |
| `unbounded_read` | `read_text()`、`read_bytes()`、`json.load()`、不带长度的 `read()` | `fxapk/`、`plugins/*/src/` | 用 `fxapk.core.json_io` 的有界读取并给出上限 |
| `evidence_hand_copy` | `Evidence(...)` / `scoped_evidence(...)` 有三个以上字段从同一个对象逐字段抄来 | 同上 | `dataclasses.replace` 或 `report_io._evidence_from_dict` |
| `status_default` | 状态类键缺失时给了确定取值，如 `.get("status", "failed")`、`.get("status") or "ok"` | 同上，另含 `fxapk/` 下的 `.j2` 模板 | 保留 `None` 或“未记录”类取值 |
| `fake_clock_reads_real_clock` | 用例把被测模块的时钟换成假的，同一用例里又读 `time.monotonic()` / `time.time()` | `tests/` | 假时钟的起点用固定数值 |

- 存量记在 `tests/contracts/recurrence_rules_baseline.json`，与现实双向比对：新增立刻变红，消除后也要同步。`silent_limit_exit`、`evidence_hand_copy`、`fake_clock_reads_real_clock` 三条的每个条目必须写 `reason`（说明为什么可以保留，或它是哪一种待补的存量缺口）。
- 新增项先改代码。确认可以保留或已经消除时，运行 `python -m tests.contracts.recurrence_rules --write`，补上 `reason`，并同步 `test_recurrence_rules.py` 里的 `EXPECTED_TOTALS`。

## CI 安装方式

- CI 装 `pip install -e "."`：可选依赖进 `pyproject` extra，需要它的 CI job 要装；依赖 extra 的测试 `pytest.importorskip`。可选插件默认发现不得让坏插件拖垮核心命令。
- `fixed-jadx-snapshot` 作业例外：按锁安装运行依赖与 pytest，不可编辑安装项目；隔离 worker 直接从暂存树导入项目，刻意不加载 `.pth` 可编辑映射。

### 复验根锁与普通安装

`audit` 在独立环境按 `pyproject.toml` 做普通安装和 `--path` 审计。`audit-locked` 从
`requirements.lock` 安装，逐项比对当前平台应装的发行包、实际安装记录和 PyPI 审计回执。
两者分别运行。ASC 的锁、外部工具和开发工具各自维护，不计入根锁覆盖数。

在仓库根目录用相同平台与 Python 版本创建三个空环境。以下命令适用于 Linux 和 macOS。

```bash
set -eu
work=$(mktemp -d)
for env in regular forensic audit; do
    python -m venv "$work/$env"
done
regular="$work/regular/bin/python"
forensic="$work/forensic/bin/python"
audit="$work/audit/bin/python"
"$regular" -m pip install --upgrade pip
"$regular" -m pip install .
"$regular" -m pip check
"$forensic" -m pip install -r requirements.lock
"$forensic" -m pip install --no-deps .
"$forensic" -m pip check
"$audit" -m pip install "pip-audit==2.10.1" "packaging>=22"
regular_site=$("$regular" -c "import sysconfig; print(sysconfig.get_path('purelib'))")
locked_site=$("$forensic" -c "import sysconfig; print(sysconfig.get_path('purelib'))")
"$audit" tools/audit_retry.py "$regular_site"
"$audit" -m tools.audit_lock --site "$locked_site" --lock requirements.lock
```

Windows 使用每个环境下的 `Scripts\python.exe`。保留两份安装日志、`pip list --format=json`、
审计输出和退出码。锁回执的 `lock_sha256` 按工作树实际字节计算，跨平台比较须留意换行。
`selected` 与 `excluded` 按运行审计的解释器求值。`outside_lock` 单列项目自身及锁外的
`pip`、`setuptools`、`wheel`。环境空缺、版本漂移、多装或漏审均失败。
工具按验证过的精确版本请求实时审计。每个包内按公告 ID 与别名的交集传递合并，
`raw_findings` 保留原始条数，`findings` 列出去重结果。

只有完整覆盖且未命中已知公告时，根锁检查才返回 0 和 `AUDIT_COMPLETED`。
命中为 `AUDIT_FINDINGS`。目录与版本错误见 `AUDIT_SITE_*`，回执不完整见 `AUDIT_REPORT_*`。
网络、超时和工具错误同样阻断检查，不能据此判定无命中。用
`python -m pytest -q tests/test_audit_lock.py tests/test_audit_retry.py tests/test_requirements_lock.py`
离线复验旧版命中、错指环境和失败分支。固定公告样本仅供测试。

本轮根锁更新了 [certifi](https://github.com/advisories/GHSA-6q48-6c7w-9gw2)、
[cryptography](https://github.com/advisories/GHSA-g6cj-pr64-35w5) 和
[urllib3](https://github.com/advisories/GHSA-8988-9cw3-xx77)。`certifi` 和 `urllib3` 由上游传递引入。
`pcap`、`dynamic` 与 `review` 共用 `cryptography>=42.0`。保留安装约束，避免给已有消费者
额外施加取证环境的版本限制。普通安装可能沿用已有旧包，升级已有环境需另核实际版本和审计结果。
根锁还补齐了 SQLAlchemy 在指定架构上使用的 `greenlet`，以及 IPython 在非 Windows、
非 Emscripten 平台所需的 `pexpect` 和它依赖的 `ptyprocess`。这些条件取自对应发行包的
`Requires-Dist`。更新上游后请对不同平台重算依赖闭包，仅比较本机的 `pip freeze` 会漏掉其他平台的依赖。
要复现历史分析，请取对应提交的根锁，并对照报告里的 `meta.dependency_versions`。

## CI 计时

- `test` 作业每次打印 CPU 型号、核数与 xdist `-n auto` 实际 worker 数（`Report runner CPU and xdist worker count` 步骤），各平台 pytest 带 `--durations=50 --durations-min=1`，JUnit 上传为 `junit-<os>-py<ver>-<attempt>` artifact（保留 30 天）。Linux 覆盖率步骤日志里的 `ci-phase` 行是各阶段的起止时间戳。
- 改 CI 调度或环境前先用 `CI bench` 工作流（`.github/workflows/ci-bench.yml`，仅手动触发，不是门禁）测：同一台 runner 按 A-B-B-A 顺序各跑一次完整用例，可并行开多台。例：`gh workflow run ci-bench.yml -f os=windows-latest -f a_args="-n auto" -f b_args="-n logical" -f replicas="[1,2,3]"`；覆盖率方式对比用 `a_args`/`b_args` 带 `--cov=fxapk`、`b_env="COVERAGE_CORE=sysmon"`。
- 下载各台的 `ci-bench-<run_id>-<n>` artifact 后用 `python tools/ci_bench.py summarize <result-*.json>` 汇总：给出 B−A 配对差的中位数与 bootstrap 90% 区间，少于 6 对不下结论；任一运行失败、用例集合或 skip 集合不一致、覆盖率逐文件已执行行变化都会列出并 exit 1。Linux 基础命令排除 ci.yml 在并行阶段外单独跑的节点，结果里的 `base_excluded` 列出这些节点。

## 发布证据演练与 wheel 冒烟

- 发布证据演练（`release-evidence-check.yml`）也不安装核心包：构建作业只装构建工具，预检直接读取源码并核对由 [发行包清单](tools/release_preflight.py) 声明的 8 个发行包共 16 份归档与 `SHA256SUMS.txt`（含 `fxapk-hermes`、`fxapk-mcp` 与 `fxapk-ebpf`；演练仅上传核验清单、不发布也不打标签，正式 PyPI 仍仅发布核心包）；独立回读作业只用 `gh` 和 SHA-256 核验清单。离线 wheel 冒烟用隔离 venv 下的 `python -I tools/release_smoke.py --expect-version <版本>` 与 `python -I tools/release_plugin_smoke.py --expect-version <版本> core|registered|full`（`full` 覆盖 8 份本地预构建 wheel 与合成离线流水线，不联网、不发布）。

构建清单的留存与回读约定见 [.github/RELEASE-EVIDENCE.md](.github/RELEASE-EVIDENCE.md)。

## 发版基线对照

发版前用真实样本对上一个标签做一次离线对照：

```bash
python tools/release_baseline_diff.py --base v2.12.2 --sample <样本1> --sample <样本2> --out <目录>
```

- 基准版本由 `git archive` 导出到临时目录，不动工作树；两边都只跑 `analyze --offline`，子进程拦截全部套接字调用与 adb / frida 等外部工具。
- 端点、线索、发现相对基准少了条目，分析器状态或 `analysis_status` 变差，退出码由 0 变成非 0，或出现基准没有的出网尝试，退出码为 1；多出来的条目只列出。基准或候选自身跑不起来时退出码为 2。
- `--out` 须为不存在或空的目录，否则退出码为 2；分析子进程非零退出时不采信目录里的 `summary.json`，避免把上一轮的摘要当成本轮结果。
- 确属计划内去掉的条目，把输出里的条目编号连同原因写进 JSON（`{"<编号>": "<原因>"}`），用 `--allow-removed` 传入。
- 默认只打印取值的长度与摘要前缀；`--show-values` 打印原值，输出只留本机。样本与对照结果不入库。

### 逐项复核调证变化

原命令保留离线双树和删除门禁。用可重复的 `--report-pair OLD NEW` 另行复核两份既有报告，例如包含服务商、动态或网页材料的报告。每对的 `meta.sample_sha256` 必须一致并匹配本轮某个 `--sample` 文件。两侧按同一套规则比较，分开记录 `samples` 与 `report_pairs`，各轮观测独立。

```bash
python tools/release_baseline_diff.py --base HEAD --sample fixture.apk --report-pair old.json new.json --strict-review --out first
python tools/release_baseline_diff.py --base HEAD --sample fixture.apk --report-pair old.json new.json --strict-review --recheck first <上次保存的摘要> --decisions decisions.json --out checked
```

新增建议调证、升档、接收方变化、证据减弱而原建议未降及无法配对的线索进入复核。普通新增只列示。旧四元组删除仍独立报警，`--allow-removed` 不能代替逐项复核。默认保留原退出码。使用 `--strict-review` 时仅剩未决项返回 4，已知回退或明确拒绝返回 1，输入或执行错误返回 2，其余返回 0。

逐项比较使用两份报告各自的复核原件，按线索配对后重算，不读缓存摘要，也不受复核页展示条数限制。原建议未降时，已核事实失去支持、精确引用退为方法上下文或起草资格丢失等情况进入 `weaker_evidence`。同一条线索多项减弱合并为一次待核，逐项理由保留在本机 `fields.review_*`。核对时分别检查原始与有效建议、主体和受文角色、实连和双向、独立出函依据。单项减弱不会自动改变建议或撤销草稿。

首次分析后，独立留存命令打印的 `baseline-diff.json` SHA-256 和原目录。在本机核对该文件的 `lead_review` 及两侧原件，跨环境分享仅使用 `lead-review.json` 中的编号、状态和计数。决定文件按完整编号登记，例如 `{"<64位编号>":{"decision":"accept","review_id":"fixture-01","reason":"已逐条核对两侧原件"}}`。拒绝用 `reject`，空理由、重复键和通配编号无效。

`--recheck` 只重读原分析目录，重复提供相同的样本、基准和有序报告对，另选空输出目录。复核绑定样本、版本与源码、规则、两侧报告及运行摘要。输入或执行树不符时重新分析。保留原始分析回执，复核结果不能替代一次新的双树执行。

## 线索评测协议

先按独立材料列目标，包含两个版本都未报出的目标。人工审阅者不看预测或版本。分歧用原有 supersedes 和 reason_codes 追踪。未裁定的有效性、归属用 unknown，不知道的主体、受文方和建议用 null。真实输入、摘要、逐条结果与审阅理由均留在受控环境。对外只提供不透明编号和汇总计数。

沿用 `clue_judgment` 的 JSONL 公共字段。v2 行的 `schema_version` 为 `2.0`，增加必填键 `sample_sha256`、`subject_ref`、`recipient_ref`、`advice`。以独立清单中的原值调用 `fxapk.core.clue_metrics.clue_ref(sample_sha256, category, value)`。主体、受文方用 `actor_ref(category, role, name)`，角色采用报告中的 subject_role、recipient_role，缺省分别为 subject、recipient。相同文本跨类别或角色不能互认。v1 行可回放，未绑定的标签不用于推算独立目标总量。

同一对象仅一条时沿用原编号。多条时，复核记录的 `object_id` 和评测绑定的 `object_ref` 分别保留各自原先的对象编号。用独立材料按对象分组，通过 `fxapk.core.observations.instance_anchors(rows)` 取 `anchors[id(row)]`，传给 `clue_ref(sample_sha256, category, value, anchors=...)`。这里的 `id(row)` 只在本次计算中取回原行，持久编号使用样本、类别、值与独有来源摘要。优先用完整观测坐标，其次用本组独有的来源与位置组合。共享坐标、受文方、展示次序和建议不参与消歧。来源集合发生变化时需要回查原件，不能照抄候选预测制作独立标签。

外部验收要求确认的人工作答、独立复核依据、queue-external 来源和 gold_external 或 adversarial 层。可选 `--evidence` 为 JSON 对象，键为标签的 evidence_ref。每项记录 `path`、`sha256`、`sample_sha256`、`clue_ref`，路径相对于清单所在目录，必须在该目录内。未回查成功会单列缺口。人审质量及证据内容由独立评审负责，软件核对身份和文件摘要。

```bash
fxapk recognize split build --corpus corpus --time-table time.json --config config.json --labels labels.jsonl --out split.json
fxapk recognize clue-seal --corpus corpus --time-table time.json --config config.json --labels labels.jsonl --manifest split.json --protocol protocol.json --evidence evidence.json --out seal.json
fxapk recognize clue-pair --seal seal.json --seal-sha256 "$PIN" --labels labels.jsonl --manifest split.json --evidence evidence.json --runs runs.json --out paired.json
```

在查看输出前独立保管首次封存打印的 SHA-256，作为上述 PIN。封存从原始语料重新构建切分。同案、确认家族、确认正关联和派生关系合并为独立单元。训练与校准样本不参加测试。示例协议如下，版本与修订标识应换成实际值。

```json
{
  "population": "synthetic",
  "top_n": 10,
  "stopping_rule": "one paired run",
  "versions": {
    "base": {"revision": "1111111111111111111111111111111111111111", "tool_version": "1", "ruleset_digest": "abcd"},
    "candidate": {"revision": "2222222222222222222222222222222222222222", "tool_version": "2", "ruleset_digest": "abcd"}
  }
}
```

分别封存 synthetic、internal 和 external。仅外部集有资格报告真实效果。可在协议内预先设 `criteria` 对象，含 `primary`（strict_joint、target_recall 或 ownership_hit）、`min_units`、`min_coverage`、`max_recall_loss`。未约定时只给观察结果。停止条件由评测负责人执行，签收前核对封存时间和运行记录。

先让两侧使用同一版本复跑，再按预定版本配对。运行清单以 `{"entries":[]}` 为外层。每个测试样本必须有 base 和 candidate 两侧的 offline 与 supplemented 共四项，每项有 `sample_sha256`、`side`、`mode`、`revision`、`status`。complete、partial 另填 `report`（相对清单目录的路径）及原件 `sha256`。failed 不增加命中，missing 单列缺材料。运行清单声明提交与证据面，评测程序核对声明、报告版本、规则和原件摘要。保留产生报告的运行记录，不能用版本号推证构建来源。若有 D04 回执，增加 `--review baseline-diff.json --review-sha256 "$REVIEW_PIN"`，按双侧版本、样本与原报告摘要关联决定。

各样本分别报告 Top-5、协议指定的前 N 条及完整列表。有效性分类只用已裁定标签，严格联合命中分母为入选有标签条数，分子要求真值和预测均有效且匹配已知归属。目标召回分母含独立清单内所有已确认有效目标。失败计未检出，缺材料从配对差值两侧同时排除，另列成功子集和覆盖率。分层及总体按合并分子、分母计率。按独立单元同步有放回抽样 2,000 次，固定种子 0，给出差值的 95% 百分位区间。少于两个单元或不足 95% 有效抽样时不给区间。观察性结果不自动改变排序或建议。

`clue-pair` 对每个样本的离线和补充材料模式分别配对。两侧的 `rows`、`missed` 和配对差值保留封存的前 N 条口径。`changes`、`shared_gaps` 和工程验收按完整列表及独立标注逐对象比对。即使排在前 N 条之外，“建议调证”线索新增错误受文方也会触发 `review`，可按样本、模式、对象编号和两侧排名回查。同一错指仅改变排名不计新增，改指另一错误受文方则计为新增。修正其他对象的错误不能抵消新增错误。

## JADX 报告固定回归

走 JADX 报告固定回归时，在仓库根目录暂存候选后运行 `sh .githooks/pre-commit --fixed-jadx`。需要已装 pytest 和项目测试依赖；默认临时目录有 Git 祖先时，用 `--scratch <目录>` 指定可写的独立临时目录。命令只在暂存快照上执行 18 个合成 JADX JSON、HTML、digest 用例和 1 个 Java 可见性用例，通过回执含 `index_tree`。退出码 0 为通过，1 为回归拒绝或暂存快照发生变化，2 为准备失败。仅在可信仓库中运行，提交前核对回执树仍是待提交树。

## 单机 Linux 候选提交

单机 Linux 候选提交用 `python -I tools/local_candidate_commit.py --state-dir <私有账本目录> submit --task-id <ID> --source <本地Git对象库> --base <完整父SHA> --tree <预期树SHA> --patch <可信补丁> --patch-sha256 <补丁SHA256> --message <说明> --scratch <无Git祖先的独立目录>`。只运行预先审查的本地合成候选与固定门禁，支持相同任务重放。保留临时仓以便重验。同 ID 换输入返回 3，锁被占用返回 75，已通过返回 0，拒绝返回 1，输入或候选不可核验返回 2，门禁进程超时返回 124，派发器期限到期返回 125，中断返回 130。`--timeout` 和 `--deadline` 分别默认 120 秒、130 秒，停止信号另有最多 4 秒的等待。将 `submit` 换成 `status` 并去掉其参数可看历史状态和失败原因。通过证明以重新核对本地 Git 对象的成功 `submit` 回执为准。超时或中断保留现场且不自动重派，临时仓可能残留提交。只支持单机本地账本，清理范围限受控进程组，未验证掉电恢复。

历史任务需保留原 `task_id`、原输入、同一套经审计的调度器和门禁源码，以及原 Git 基线与结果树。门禁源码升级后，即使其他参数不变，同一 ID 重放也会返回 3（输入冲突）；`status` 只查询已保存状态，不代表重新验收。不要覆盖或重新标记旧记录。只有明确决定重跑并核实当前 base 和 tree 后，才用新的任务 ID 建立独立记录。

## 泄漏扫描

提交前泄漏扫描由上文「环境准备」里的 `git config core.hooksPath .githooks` 开启。

hook 扫已 staged 新增行，默认阻断疑似真实地址/凭据、中文人名+案、QQ/微信/Telegram 联系方式、二开包名，finding 值自动脱敏。公开第三方库误判应登记到 `rules/`（`bank_packages`/`sdks`），不加行内豁免；豁免（行内注释 `leak-scan:` 后接 `allow` 与理由）只给判据要求真值字面的夹具，同一理由 ≥20 行触发 `bulk_exemption`。分支已有 commit 时用 `leak-scan --base origin/master --strict`（= CI），`--staged` 看不到已提交改动。文档里不要把豁免 token 连写成完整形态。夹具优先用保留地址和域名；必须具备公网语义时用 mock 或可审计合成夹具。

## 行为规则对应的守门测试

`AGENTS.md` 里的下列规则由测试锁定；改规则或改实现时一并核对：

- CDN 没有 Origin 必须保持 `partial`：`tests/test_closure.py::test_cdn_without_origin_cannot_be_complete`。
- `auto --strict-case` 的 5/6 由 `tests/test_auto.py`、`case close` 的 0/5/6 由 `tests/test_case_cli.py` 锁定。
- `service_operator` 只采信三类正向核验来源、其余恒 unknown：`tests/test_attribution.py` 与 `tests/formal/test_z3_wk01_eight_invariants.py`。
- 不脱敏出口名单的接线与文档同步：`tests/test_redact.py` 按完整命令比对 `AGENTS.md` 中含 `UNREDACTED_AGENT_COMMANDS` 的那一行，改动时整行同步。
- `AGENTS.md` 自身：`tests/test_agents_development_visibility.py` 要求「### 开发约定」标题恰好出现一次、该节在文件前 16 KiB 内结束，且全文按 CRLF 换行计不超过 16,384 字节（LF 检出按每行多 1 字节折算）；`tests/test_doc_single_source_inventory.py` 要求其中的 MCP 工具清单、发行包数量、归档数量和 `SHA256SUMS.txt` 与源码一致。
- 直接读取文档的测试还有 `tests/test_usage_command_reference.py`（`USAGE.md` 与 `USAGE.en.md` 的命令表）和 `tests/test_doc_install_versions.py`（安装文档不手写具体版本）。
