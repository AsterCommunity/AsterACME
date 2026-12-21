---
title: "RFC 0004: 日志、世代晋升与删除"
---

| 字段 | 值 |
| --- | --- |
| 编号 | RFC 0004 |
| 状态 | Implemented |
| 日期 | 2026-12-21 |
| 跟踪 issue | [#145](https://github.com/AsterCommunity/AsterACME/issues/145) |
| 批准记录 | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## 决策：谁有权选择当前证书？

同一托管名称下，世代 A 正在使用，B 已写好证书链。进程在替换 `in_use` 和保存 `cert.toml` 之间退出。仅看链接会误以为 B 已提交；仅看 B 的签发日志又可能错过已经完成的提交。**目录中的 `cert.toml` 决定选中世代，视图与材料决定这个选择能否安全使用。** 文件名、修改时间和最新订单均不能替代该判断。

## 身份与写入顺序

- 托管名称不是操作 ID，CA 也可能复用订单 URL。每个世代固定密钥、CSR 和账户绑定。恢复不得生成替代材料，不得用历史世代覆盖新的选择。
- 查询只给出快照。写入按账户再证书的顺序持有涉及的租约，部署配置锁先于证书锁。持锁后重新读身份、定义和检查点，拒绝过时的确认。调用方取消等待时，阻塞写任务仍持有租约直到结束。
- 晋升依次写入并校验产物、保存 `Promoting` 日志、发布内部视图、提交目录选择、收尾视图、保存 `Completed`。写入报错不证明提交没有发生。重新观察磁盘，预览和实际恢复应使用同一份计划。

| 重启时的证据 | 决策 |
| --- | --- |
| 视图指向 B，目录仍选 A | 未提交 B。验证归属后恢复 A，不能将 B 自动当作当前证书。 |
| 目录已选 B，日志尚未完成 | 验证 B 的产物与视图；只有可结算时才补完本地步骤，不向 CA 重新申请。 |
| 副本冲突、材料缺失或无法验证归属 | 保留证据并报告；能列出记录不代表可以执行或覆盖。 |

Unix 使用相对链接，Windows 使用可恢复副本。不能承诺整组文件原子替换或断电后所有目录项都持久。对完整副本的使用检查和对删除中断后剩余文件的归属检查不能互换。

## 删除与部署是独立操作

`cert remove --failed` 只清理有明确失败证据且非当前的未签发世代。`--all` 恢复需要原来的 `all` 标记；确认后重新核对，标记丢失、范围改变或剩余配置不安全就停止。没有标记、配置和世代时只能尝试删除空目录。`--history` 则先将选中的历史目录改名到 `.removed`，下次可继续清除受管文件。未知用户文件不能递归删除。

外部部署不复用 `in_use` 切换。先准备全部普通文件，再逐一替换，所有发布成功后才 reload。部分替换不承诺自动回滚。`ReloadUncertain` 不自动重放；即使已部署也不能据此推断服务健康。吊销、删除本地材料、清理 DNS 和撤回部署副本不是同一操作。

## 兼容与验收

保持 `account.toml` 和 `operation.toml` 的边界：读取 alpha.4 的 v1 本身不重写，下一次保存写 v2，旧版不能降级读取。这不是对所有历史格式的承诺。用户操作见[备份与迁移](/admin/data-dir/)。

对照[晋升矩阵](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/promotion/tests.rs)、[中断恢复](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme_cli_storage/src/issuance/tests/removal_recovery.rs)和[部署矩阵](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme/src/deployment/tests.rs)。必须覆盖提交两侧、锁等待取消、陈旧快照、链接和副本、不安全配置和 reload 结果未知。平台保证要有原生验证，交叉编译不能替代。

## 实施与验证

晋升按 28 个状态与事件组合核对效果顺序。部署矩阵覆盖 465 个组合，包括普通启动失败与已有 reload 不确定性下的失败。恢复测试使用 alpha.4 文件，分别覆盖选择提交前后、标记变化和受管文件保留。

[晋升表](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/promotion/transitions.md) · [部署表](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/src/deployment/transitions.md) · [旧版恢复](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/alpha4_promotions.rs) · [删除确认](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli_storage/src/issuance/tests/removal_recovery.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI 检查](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
