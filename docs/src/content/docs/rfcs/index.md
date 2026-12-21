---
title: AsterACME RFC 流程与列表
description: 查找架构决策、提出修订、区分维护者批准与实施证据。
---

这里记录 **AsterACME 自己的跨 crate 决策**。编号、跟踪 issue 和批准都属于本仓库。比如本文的 RFC 0003 讨论副作用证据，不是 AsterForge 的 TLS 规范。ACME 的互联网标准另见 [IETF 规范索引](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc-reference.md)。

## 决策目录

| 编号 | 决策 | 状态 | 跟踪 issue |
| --- | --- | --- | --- |
| [0001](/rfcs/0001-dns-provider-protocol/) | DNS Provider 协议（ADPP） | Accepted | — |
| [0002](/rfcs/0002-crate-boundaries/) | Crate 边界与公共契约 | Implemented | [#143](https://github.com/AsterCommunity/AsterACME/issues/143) |
| [0003](/rfcs/0003-workflow-evidence/) | 状态机与副作用证据 | Implemented | [#144](https://github.com/AsterCommunity/AsterACME/issues/144) |
| [0004](/rfcs/0004-durable-recovery/) | 日志、世代晋升与删除 | Implemented | [#145](https://github.com/AsterCommunity/AsterACME/issues/145) |
| [0005](/rfcs/0005-renewal-scheduling/) | 续期准入与重试期限 | Implemented | [#146](https://github.com/AsterCommunity/AsterACME/issues/146) |

0001 在采用跟踪单流程前已接受，保留原编号和原文。维护者于 [2026-12-21 批准 RFC 0002–0005](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836)。批准确立了设计契约；实施和验收见 [#148](https://github.com/AsterCommunity/AsterACME/pull/148) 和各份 RFC 的证据链接。ADPP 互操作验收单独跟踪。

## 什么时候需要 RFC？

改变 crate 的职责或依赖方向、嵌入者的跨层契约、对外协议、持久化身份、恢复或副作用边界时，需要 RFC。拿不准时，先问：换一个存储或 solver 实现，是否必须遵守同一条规则？若只改内部组织、命令文案或修复违反现有契约的实现，更新对应模块、测试和使用说明即可。

## 从提案到实施

1. 同时查目录和[已有跟踪单](https://github.com/AsterCommunity/AsterACME/issues?q=is%3Aissue%20RFC%20in%3Atitle)。在本仓库用 [RFC 表单](https://github.com/AsterCommunity/AsterACME/issues/new?template=rfc.yml) 开 `RFC NNNN: <标题>`，取尚未保留的下一个四位数。撤回、取代都不回收编号；并行提案合并前复核。
2. 从[编写模板](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc/README.md)开始，在 `docs/src/content/docs/rfcs/` 与 `docs/src/content/docs/en/rfcs/` 提交同名 `NNNN-<slug>.md`。同一 PR 更新两份目录、侧栏、开发者导航和跟踪单。编号、日期、状态、issue 和决策内容必须一致。
3. AsterACME 维护者在跟踪单或 PR **明确批准**后，把两种语言的状态一起改为 `Accepted`，记录日期和批准链接。实现 PR 引用跟踪单，逐项补验收证据。仍有缺口时不要自动关单。
4. 验收全部通过后，链接实现、测试及约定的外部验证，更新为 `Implemented`。已实施不代表已经发版或所有 CA 均支持。

| 状态 | 含义 |
| --- | --- |
| `Proposed` | 待评审；不覆盖已接受的契约。 |
| `Accepted` | 已批准的实现目标；未必已完成。 |
| `Implemented` | 约定范围已有实现和验收证据。 |
| `Withdrawn` | 提案撤回；保留原文和原因。 |
| `Superseded` | 由后继 RFC 取代；两份文档相互链接并说明迁移。 |

## 如何修订

文字勘误通过普通 PR 修正。改变约束但不改变决策主题时，在原文附带日期的修订，写明替换哪条规则、兼容性、验收和批准记录。待审修订不能悄悄改写现行规则。替换核心设计时另开编号，待新决策获批后再把旧文标成 `Superseded`。变更用户行为或公开 API 时同步使用指南和双语更新日志。
