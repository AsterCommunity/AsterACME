---
title: "RFC 0002: Crate 边界与公共契约"
---

| 字段 | 值 |
| --- | --- |
| 编号 | RFC 0002 |
| 状态 | Implemented |
| 日期 | 2026-12-21 |
| 跟踪 issue | [#143](https://github.com/AsterCommunity/AsterACME/issues/143) |
| 批准记录 | [2026-12-21](https://github.com/AsterCommunity/AsterACME/pull/147#issuecomment-7914685836) |

## 要解决的问题

如果 CLI 用一套条件决定自动续期，存储在加锁后再用另一套条件选世代，用户看到的计划就可能与实际操作不同。把整个流程塞进 CLI 又会迫使嵌入者复制这些决策。本 RFC 要求**同一条业务规则只有一个所有者；观察可以重复，规则不能复制**。

## 依赖方向

箭头表示正常构建时的依赖方向，省略第三方依赖、测试依赖和部分直接边。可选 feature 也不能反转边界。

```text
aster_acme_cli ──→ aster_acme_cli_storage ──→ aster_acme
              ├──→ aster_acme_validation ───→ aster_acme (optional)
              └──→ DNS adapters ────────────→ aster_acme_dns
aster_acme ──────→ aster_acme_protocol ─────→ aster_acme_core
           ├─────→ aster_acme_core
           └─────→ aster_acme_dns
```

| 所有者 | 该层回答的问题 | 不应承担 |
| --- | --- | --- |
| `aster_acme_core` | 给定状态和观察，允许什么动作？ | HTTP、文件、系统时钟和异步运行时 |
| `aster_acme_protocol` | CA 发了什么？保留精确 URL、具名 wire 数据和未知扩展。 | 发送请求、签名、推断业务结果 |
| `aster_acme` | 如何推进账户、订单、吊销、续期和维护？定义存储、签名和 solver 契约。 | 用户目录布局、交互、启动 reload |
| `aster_acme_dns` | DNS 路由、记录身份、回执、派发和传播策略 | 决定 ACME 订单是否成功 |
| `aster_acme_validation` | 可选的 CAA、DNS 预检和可见性观察 | 代替 CA 授权；HTTP 预检实现仍在客户端 |
| `aster_acme_cli_storage` | 哪份文件和世代属于此操作？在租约内重新读取、验证并条件写入。 | 重写续期准入或决定重试间隔 |
| `aster_acme_cli` | 如何选择适配器、收集输入、执行宿主任务和呈现结果？ | 从文案反推错误类型或创建第二套签发流程 |

四个 DNS 适配器分别负责厂商决策（`aster_acme_dns_builtin`）、HTTP 执行（`aster_acme_dns_http`）、外部进程协议（`aster_acme_dns_adpp`）和解析器（`aster_acme_dns_resolver`）。AsterForge 可提供 HTTP 池、进程和故障报告机制，但不决定 ADPP、证书或 reload 的成功语义。

## 接口与替代方案

- 新公共接口必须有实际调用方。一个用途保留一条首选路径；迁移调用方、示例和测试，不保留只改名的转发层。破坏性变更写进双语更新日志。读取已发布格式是边界转换，不是保留旧 Rust API 的理由。
- 有领域含义的选择使用枚举，在产生错误的层构造类型化错误。CLI 只投影。例如 `ValidationMethod` 的持久 ID 由存储定义，CLI 通过可选 `clap` 功能复用；协议的 `ChallengeKind` 不承担 CLI 名称。
- 不把所有决策都塞进 core。需要具体证书、部署绑定或文件归属证据的规则由拥有该证据的模块实现。嵌入者可替换适配器而不必创建 CLI 数据目录。

## 依赖与验证边界

版本、来源和第三方 feature 由 workspace 声明。成员继承依赖，只暴露实际消费的可选能力；测试专用的 Tokio `test-util` 不进入生产构建。当前 HTTP 栈使用 rustls 与 AWS-LC。增加依赖需要检查解析后的生产依赖树，不只检查单个 manifest。

生产代码不使用 `unsafe`，不靠 panic 处理可恢复错误。新模块按职责拆分，生产和测试文件都不超过 1000 行。测试从真实调用边界驱动，不为测试在生产状态中增加分支。协议变更标明标准依据，厂商行为由对应适配器测试证明。模拟 CA 通过不能替代真实服务验收。

## 兼容与验收

本 RFC 不新增 API 或存储格式。以 [嵌入式签发示例](https://github.com/AsterCommunity/AsterACME/blob/main/crates/aster_acme/examples/embedded_issuance.rs) 为用例，检查不依赖 CLI 的库构建、默认关闭的可选预检、单厂商构建和 CLI 组合。预览与持锁执行对同一快照必须一致，过时快照必须被拒绝。依赖检查不替代业务归属审查。

依据：[存储职责 #6](https://github.com/AsterCommunity/AsterACME/issues/6)、[统一 solver 身份 #141](https://github.com/AsterCommunity/AsterACME/pull/141)。下一步：[状态机与副作用证据](/rfcs/0003-workflow-evidence/)。

## 实施与验证

工作区依赖方向由 Cargo 元数据检查，CLI 以外的成员逐一声明允许的直接依赖。独立构建同时运行嵌入示例，验证替换存储、签名和 solver 后仍能使用同一签发流程。持久 ID 与 CLI 参数按七种验证方法对照。

[依赖检查](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/scripts/check-precheck-features.py) · [嵌入测试](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme/examples/embedded_issuance/tests.rs) · [Solver ID](https://github.com/AsterCommunity/AsterACME/blob/c0e61f99bb032a8d29fc357ed93a12d3ee8662ee/crates/aster_acme_cli/src/commands/cert/validation/tests/method_golden.rs) · [PR #148](https://github.com/AsterCommunity/AsterACME/pull/148) · [CI 检查](https://github.com/AsterCommunity/AsterACME/pull/148/checks)
