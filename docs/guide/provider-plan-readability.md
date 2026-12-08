# 用 digest 和 provider-plan 复核案件

| 先看 | 再看 | 不要据此判断 |
| --- | --- | --- |
| digest 的 `visibility` | `blocked_claims` 与逐来源覆盖 | 未评估、被阻断或空列表不等于不存在 |
| digest 的 `closure` | `status`、`checks`、`gaps`；回查原报告及证据 | 报告标为完整不等于确认了运营者身份 |
| provider-plan 的 `selected_target_count`、`truncated` | 逐目标和逐角色核验项 | 清单只供复核；零项、截断均不证明没有其他目标 |

现有用法不变：`fxapk digest report.json` 输出摘要 JSON；`fxapk case provider-plan report.json` 离线输出核验清单，默认省略目标和实体原值。两者都不是正式结论，也不要当作可直接外发的脱敏材料。

可选的本地展示函数 `fxapk.report.digest.render_case_review_overview` 接受已生成的摘要与清单，只显示固定状态说明和有界计数。它不是新的 CLI 选项，不拼接证据、不判定两份输入是否同源、不发送查询，也不改变默认 JSON 输出。
