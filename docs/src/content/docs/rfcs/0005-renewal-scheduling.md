---
title: "RFC 0005: 续期准入与重试期限"
---

| 字段 | 值 |
| --- | --- |
| 编号 | RFC 0005 |
| 状态 | Implemented |
| 日期 | 2026-12-21 |
| 跟踪 issue | [#146](https://github.com/AsterCommunity/AsterACME/issues/146) |
| 批准记录 | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## 三个时间，三个问题

假设证书明天进入续期窗口，今天的 ARI 查询收到 `429 Retry-After: 43200`。这要求客户端 12 小时后再查建议，不是把证书的续期时间改为 12 小时后。反过来，手动 `--now` 也不允许跳过创建订单时收到的 CA 限制。

| 持久证据 | 用途 | 不代表 |
| --- | --- | --- |
| `renew_at` | 证书何时进入续期窗口 | 到时必定获准创建订单 |
| `next_check_at` | 何时再查 ARI | 必须等 ARI 成功才能续期 |
| `renewal_retry` 和未完成子申请 | 本次能否重试、恢复或新开订单 | 失败后可以忘掉旧申请 |

## 刷新建议

[ARI（RFC 9773）](https://www.rfc-editor.org/rfc/rfc9773.html) 提供窗口，不替客户端决定任务调度。只为当前、已完成、未吊销且未过期、有标识的证书刷新。实际 GET 前保存意图和保守的六小时重查时间；发现目录失败或未广告端点不冒充已执行 GET。相同窗口不重复抽样；无效建议不覆盖已保存的续期时间。

- 查询成功且建议有效：按有效 `Retry-After` 调度，限制为一分钟至一天。没有有效提示时仍应用窗口，保留六小时重查计划。
- 发现失败、HTTP 错误或响应内容无效：保留原计划，取六小时保守期限和限幅后服务器期限中较晚者。带有效提示的 503 不在本轮立即重试。
- 仅超时和不带有效提示的 5xx 可在本次调用内重试，最多三次尝试，等待 1 秒、2 秒，服从取消和总期限。重启不继承上次调用的短重试许可。

## 续期准入

调度预览和持锁执行调用同一规则。对选中的前任先按状态和时间检查，再检查其未完成子申请：可以恢复的申请沿用原材料；未知的 `newOrder` 不能自动重放；同一前任有多个候选时不能猜测。吊销未确认时不得越过限制。单张证书换算法可提前申请，批量和 daemon 不能改变算法。

子申请先保存了 CA 下限，前任还未保存退避就崩溃时，新订单仍需遵守它。原申请可以进入自己的等待循环；原订单过期不使该下限失效。**同一申请**先取拒绝响应的明确期限，没有才看来自 CA 的轮询提示。**跨次失败**保留前任已有的较晚 CA 下限和未解决的不确定性。`Retry-After: 0` 留下的 100 毫秒防忙循环延迟属于本地，不是 CA 禁令。

计入退避的连续失败按 1、10、100 分钟、此后每天一次重试。`--now` 可以越过本地退避和通常的续期时间，不能越过 CA 期限或未知结果。同一维护周期中，单证书不可读要单独报告，不得被当作空库存或阻断其他证书。

## 兼容与验收

复用现有计划和世代日志，不新增独立调度文件。验证期限前、恰好到期和期限后，覆盖丢失响应、进程重启、取消、重复运行和本地时钟精度。检查 [ARI 转换表](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_core/src/renewal/refresh/transitions.md)、[退避表](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme/src/issuance/retry/transitions.md)和[持锁重试测试](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/tests/retry.rs)。操作示例见[续期与 ARI](/using/renewal/)。

## 实施与验证

ARI 执行器在保存意图和每次短重试等待后、发送 GET 前重新取时。意图写入前过期不写盘；若过期发生在意图写入期间而未发出 GET，则恢复原查询记录。已发出 GET 的失败记录在重试时过期仍保留。固定时钟回归分别在第 1、2、3 次请求前到期，断言实际 GET 数为 0、1、2。

[刷新执行器](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/src/renewal/refresh.rs) · [时钟边界](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/src/renewal/tests.rs) · [隔离测试](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/maintenance/isolation.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI 检查](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
