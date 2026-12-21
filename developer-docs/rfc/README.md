# AsterACME RFC 编写与维护

[中文 RFC 目录](../../docs/src/content/docs/rfcs/index.md) · [English RFC index](../../docs/src/content/docs/en/rfcs/index.md) · [在线阅读](https://acme.docs.astercosm.com/rfcs/)

**决策流程、状态和登记表归双语站点的 RFC 目录。** 本页是贡献者的操作入口，不另维护状态表。仓库自行分配编号、批准和验收，不继承其他项目的编号或批准记录。[IETF 规范与实现参考](../rfc-reference.md)回答协议要求，不是项目 RFC 登记表。

## 根据变更找决策

| 你准备改变什么？ | 设计依据 | 代码与验证入口 |
| --- | --- | --- |
| 外部 DNS 可执行文件的输入、输出或回执 | [0001 ADPP 原文](dns-provider-protocol/0001-asteracme-dns-provider-protocol.md) | [后端与宿主](../design/dns-backends.md) |
| crate 职责、依赖方向、嵌入契约 | [0002 Crate 边界](../../docs/src/content/docs/rfcs/0002-crate-boundaries.md) | [架构概览](../architecture.md)、[Rust 约定](../rust-guidelines.md) |
| 状态、事件、重试许可、清理或外部写入 | [0003 副作用证据](../../docs/src/content/docs/rfcs/0003-workflow-evidence.md) | [签发](../design/issuance.md)、[账户](../design/account.md)、[运行时](../design/runtime.md) |
| 文件身份、升级、晋升、删除或部署 | [0004 持久化恢复](../../docs/src/content/docs/rfcs/0004-durable-recovery.md) | [存储](../design/storage.md)、[证书生命周期](../certificate-lifecycle.md) |
| ARI、续期准入、退避和调度 | [0005 续期调度](../../docs/src/content/docs/rfcs/0005-renewal-scheduling.md) | [维护周期](../certificate-lifecycle.md#单次维护周期)、[测试入口](../testing.md) |

0001 的既有英文文件是唯一 ADPP 协议正文，站点两种语言都是导读。其余 RFC 的双语正文直接放在站点。`Proposed` 仅供评审，不能替换[当前项目契约](../project-contract.md)。维护者批准后，长期约束引用对应 RFC；`design/` 记录实现选择，测试记录只证明注明的版本与环境。

## 提交模板

在 AsterACME 创建 [RFC 跟踪单](https://github.com/AsterCommunity/AsterACME/issues/new?template=rfc.yml)，确认编号没有与其他提案冲突。使用稳定的英文短名。复制以下骨架到 `docs/src/content/docs/{,en/}rfcs/NNNN-<slug>.md`，替换示例编号、日期、issue 和占位文字。英文页元数据键依次为 `Field / Value`、`Number`、`Status`、`Date`、`Tracking issue`；状态值在两种语言中均使用目录中的英文枚举。

```markdown
---
title: "RFC NNNN: 标题"
---

| 字段 | 值 |
| --- | --- |
| 编号 | RFC NNNN |
| 状态 | Proposed |
| 日期 | YYYY-MM-DD |
| 跟踪 issue | [#N](https://github.com/AsterCommunity/AsterACME/issues/N) |

## 背景与非目标
哪个调用方遇到了什么问题？哪些行为必须保持？

## 决策与替代方案
谁拥有规则、证据和副作用？写出拒绝、取消、中断和重启时的结果。

## 兼容与验收
列出 API、落盘、CLI、升级与回退影响。把可复现的验收条件逐项放进跟踪单。
```

## 提交前检查

1. 两份 `index.md` 各登记一行，同时更新 `docs/astro.config.mts`、本页导航与任务路由。站内链接用对应语言路由，仓库引用用实际文件路径。
2. 在跟踪单关联 PR。提案合并不自动关闭实施清单。批准、修订、取代和撤回按[流程](../../docs/src/content/docs/rfcs/index.md)保留可追溯的决定。不要将 `Proposed` 写成已获批准。
3. 在仓库根运行 `python3 scripts/check-doc-links.py` 和 `python3 -m unittest discover -s scripts/tests`；在 `docs/` 执行 `bun install --frozen-lockfile`、`bun run docs:build`。检查器验证文件配对、编号、元数据及登记行，不判断译文含义、历史号码复用或维护者批准；后者由评审核实。
