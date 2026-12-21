---
title: "RFC 0003: 状态机与副作用证据"
---

| 字段 | 值 |
| --- | --- |
| 编号 | RFC 0003 |
| 状态 | Implemented |
| 日期 | 2026-12-21 |
| 跟踪 issue | [#144](https://github.com/AsterCommunity/AsterACME/issues/144) |
| 批准记录 | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## 决策：分别回答重试与清理

一次 `finalize` 收到 429。重新查询到 `ready` 可以重试原 CSR，但昨天保存的 `ready` 今天过期，不能证明 CA 没有签发。用一个 `submitted` 布尔值会在“永远只轮询”和“可以误删私钥”之间二选一。把重试许可、已知副作用和清理资格分开判断。

## 状态机契约

1. 跨层且有副作用的工作流应公开领域状态、事件、纯 `next(state, event)`、效果和拒绝原因。由一个执行器负责读时钟、采样、网络和文件操作。不能通过修改几个持久字段绕开转换。普通快照查询、输入校验和渲染不需要额外的状态机。
2. 签名准备完成后、首次发送前持久化意图。区分准备失败、意图写入失败和已发送但无答案。重启只能恢复持久检查点，不能继承上次调用的在途许可。取消不能抹掉已知结果。
3. `SubmissionOutcome` 描述传输观察，不是业务终态。即使是 2xx，也要按端点检查状态码、Location 和响应体。HTTP 408/429 优先于 Problem 名称；其他 4xx 只有合法 ACME Problem 才算明确拒绝。连接中断、5xx、缺少 Problem 的 4xx 都不能证明未执行。

## 同一观察在不同操作中的含义

| 观察 | 允许的操作 | 不能推断 |
| --- | --- | --- |
| `newOrder` 丢失 Location | 保留创建意图并报告不确定 | 重新创建等价且安全 |
| `badNonce` 被拒，替代请求准备失败 | 保存上次实际发送的拒绝、Problem 和期限 | 本地签名失败抹掉了拒绝 |
| 挑战通知收到 408/429 | 保留 `Submitted` 和下限，继续观察 | 允许自动再通知 |
| `finalize` 收到 408/429 | 保存 `FinalizeDeferred`，等待后查询；新 `ready` 才重提同一 CSR，`valid` 直接下载 | 仅凭本地过期即可删除或清理验证材料 |
| `finalize` 传输超时或响应丢失 | 保留 `FinalizeSubmitted`，只查询 | 等同于收到 HTTP 408 |
| 后一次提交收到 `orderNotReady` | 首次明确拒绝可回到 `AwaitingOrderReady`；先前有延期则保留延期 | 本次拒绝证明前一次也被拒绝 |
| 固定 CSR 明确被 `badCSR` 拒绝 | 保留完整失败证据，终止该 CSR 的恢复 | 远端订单一定为 `invalid` |

账户换钥 `Pending` 要用已保存的新钥对账，`Confirmed` 只补本地提交。吊销 `Pending` 不是已吊销，前一次结果未确认时，后续明确拒绝不能清掉前一次意图。不能把某个端点的重试规则套给所有 POST。

## DNS 写许可

内置 DNS 宿主加载旧检查点时从 `Unarmed(Unknown)` 开始。它证明可能发生过写入，不授权新写入。本次保存成功才转为 `Armed`。读不消耗许可；写只消耗一次，已超时则不派发。宿主本地失败要保留先前风险，厂商提供的确定答案按原证据报告。外部执行器遵循 [ADPP](/rfcs/0001-dns-provider-protocol/)，不是这个宿主许可模型的另一个副本。

## 兼容与验收

不从缺少响应证据的旧日志猜测延期。对新状态机逐格比较独立预期与实际状态、效果和拒绝，测试在核对后从 `next` 生成表。对每条新规则做变异检查，并覆盖写入前后中断、关闭会话、重新打开及精确请求次数。吊销、部署和晋升也从独立矩阵核对过的实际转换生成表，厂商内部决策仍使用各自的领域矩阵。

检查 [签发转换表](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_core/src/issuance/transitions.md)、[DNS 派发表](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_dns/src/operation/dispatch/transitions.md)、[恢复测试](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/tests/resubmission.rs)。另见 [RFC 0004](/rfcs/0004-durable-recovery/) 和 [RFC 0005](/rfcs/0005-renewal-scheduling/)。

## 实施与验证

吊销的 40 个组合区分首次提交与已有未确认意图下的重试。独立预期核对绑定、原始请求时间和结果后才写入转换表。签发与挑战分别覆盖延期、明确拒绝和未知结果。

[吊销实现](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_core/src/revocation.rs) · [转换表](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_core/src/revocation/transitions.md) · [重启回归](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/resubmission.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI 检查](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
