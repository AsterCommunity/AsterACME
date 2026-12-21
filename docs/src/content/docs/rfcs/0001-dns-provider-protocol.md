---
title: "RFC 0001: DNS Provider 协议（ADPP）"
---

| 字段 | 值 |
| --- | --- |
| 编号 | RFC 0001 |
| 状态 | Accepted |
| 日期 | 2026-11-14 |
| 跟踪 issue | — |

## 本页与原文的关系

[ADPP 规范原文（英文）](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md) 是本 RFC 的唯一协议正文。它早于现有跟踪单流程。本页提供导读，不替换原文中的字段、错误码或验收条款。

## 写入与清理的单位是一条记录

ADPP v1 以 `com.astercosm.acme.adpp` 标识协议。客户端直接启动受信任的可执行文件，不拼 shell 命令。一次调用通过 stdin 输入一个 JSON 请求，通过 stdout 读取一个 JSON 响应。`provider_custom` 整体视为敏感数据，不进入日志或签发记录。

假设两份证书共用 `_acme-challenge.example.org`。执行 `present` 后若响应丢失，下一次使用相同的 `publication_id` 和保存的记录内容对账，不换 ID 重建。`request_id` 只关联一次调用。每条记录都要返回自己的回执或错误；进程成功退出不能证明所有记录都已发布。

`cleanup` 根据回执判断所有权。`preexisting` 值不删除；`created` 也不能授权删除同名的其他 TXT 值。CNAME 改变不允许把旧回执套到新目标。

## 实施证据

仓库包含外部适配器、Profile、路由和回执存储。原文要求的真实 DNS 与 staging 互操作验收独立于本地测试；状态仍是 `Accepted`。参见 [Provider 使用指南](/admin/dns-providers/) 和 [RFC 0003 的宿主写许可](/rfcs/0003-workflow-evidence/)。

[验收记录](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/issuance-testing.md#adpp-验收证据边界)区分历史 Cloudflare staging 测试和当前版本的本地测试。此次没有重新执行真实 DNS 写入或 CA 签发。
