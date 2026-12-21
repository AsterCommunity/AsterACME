# 架构概览

AsterACME 提供可嵌入的 Rust ACME 客户端与 CLI。本文只说明层次、调用链和模块归属；长期约束见[项目契约](project-contract.md)，按任务找代码见[任务路由](task-routing.md)。

## 从决策到实现

本页记录 `main` 中可查的实现路径。设计约束和替代方案见 [AsterACME RFC 目录](../docs/src/content/docs/rfcs/index.md)。[0002](../docs/src/content/docs/rfcs/0002-crate-boundaries.md) 解释依赖方向，[0003](../docs/src/content/docs/rfcs/0003-workflow-evidence.md) 解释重试与清理证据，[0004](../docs/src/content/docs/rfcs/0004-durable-recovery.md) 解释持久化与恢复，[0005](../docs/src/content/docs/rfcs/0005-renewal-scheduling.md) 解释调度。通过[编写入口](rfc/README.md)跟踪提案；代码合并不替代规范批准。

## Crate 所有权

| Crate | 负责 | 不负责 |
| --- | --- | --- |
| `aster_acme_core` | 账户、订单、授权、challenge、续期和吊销的纯状态决策 | HTTP、文件、运行时、交互 |
| `aster_acme_protocol` | 具名wire模型、directory与Provider、精确URL、Problem、JWS结构 | HTTP执行、签名、CLI输出DTO |
| `aster_acme` | ACME编排、JWS签名、transport、证书校验、材料推导、对象安全存储/solver契约、维护周期编排与重试准入策略 | 文件布局、终端、部署进程 |
| `aster_acme_dns` | DNS发布记录/回执、后端registry、effects/runner、CNAME/传播策略 | 具体resolver、进程、凭据解释和CA推进 |
| `aster_acme_dns_builtin` | feature选中的厂商配置/API状态机 | HTTP、文件、CLI交互、CA推进 |
| `aster_acme_dns_http` | Forge HTTP执行、响应大小/取消/期限 | 厂商签名、错误语义、自动重试、文件存储 |
| `aster_acme_dns_adpp` | ADPP wire、外部provider适配、响应校验和错误分类 | 终端、文件布局、ACME推进 |
| `aster_acme_dns_resolver` | Hickory系统查询adapter，保留初始化/查询原因 | vendor/修补依赖、公共DNS回退、DNS写入 |
| `aster_acme_validation` | CAA/TXT建议性预检与DNS可见性检查 | HTTP预检、ACME协议推进、CLI选择 |
| `aster_acme_cli_storage` | 账户/证书文件、查询、租约、恢复、部署文件发布及检查点的条件写入 | 续期/部署准入、退避计算、CLI配置schema、CA请求、reload进程 |
| `aster_acme_cli` | 参数/配置、交互、solver适配、维护任务执行器、报告、reload | 重新实现协议状态机、维护候选筛选或重试准入 |

依赖由外向内。Forge提供产品无关机制，包括受限子进程生命周期；ACME保留ADPP/reload的协议错误映射、重试、输出及不确定副作用策略。不要因为潜在复用就迁移ACME领域语义。具体文件/锁留在CLI storage，嵌入者可替换为数据库或远程签名器。

## 入口与执行链

```text
CLI app / dispatch
  → commands/{account,cert,provider,daemon} 解析输入并构造适配器
  → AccountService / Workflow / RevocationService / maintenance::run_cycle
  → 领域决策与协议模型 → transport / signer / store / solver
  → 类型化结果 → CLI render（不执行副作用）
```

执行返回类型化报告，render不执行存储、HTTP或进程。`CommandContext`拥有本次输出与共享HTTP池；`ExecutionContext`显式携带取消令牌与期限`Deadline`（`At`单调时刻或`Unbounded`），CA发现、签发和自动部署共用剩余预算；只有手动部署使用`Unbounded`，仅靠取消结束。DNS provider solver拒绝无期限上下文。

账户写入显式接收当前 `Arc<dyn AccountLease>`，后台写任务克隆并持有到结束；独立本地编辑由文件适配器新获取租约。换钥与签发会话分别串行化自身IO，不通过全局状态推断租约归属。

### 内部模块导航

账户公共契约和服务构造留在 `account`，协议操作按 `account/{registration,rotation,lifecycle}` 分开。签发公共类型仍从 `issuance` 导入，定义按 `request`、`validation`、`retry`、`record`、`error` 组织；`issuance::service::IssueService` 保留原公共入口，其授权、订单提交、证书保存、发布生命周期、响应解析与执行预算分别归 `service/` 下的对应模块。

CLI 的 `cert::execute` 负责命令分发，`execute/{issuance,transaction,foreground,inspection,failure}` 分别负责输入准备、持锁事务、solver/工作流适配、查询与失败报告。`cert::render` 负责报告分发，按 inspection、details、materials、outcome、batch、maintenance、lifecycle 和 deployment 划分纯呈现。部署的 command、configuration、automatic、publication、reload_state 分别拥有命令、配置、自动调度、文件发布和 reload 检查点；CLI reload adapter只负责将Forge进程结果转换为部署事件和状态。

续期的 `renewal::admission` 拥有前台准入、失败记账资格与未完成世代选择；`core::renewal` 拥有本地退避、CA 期限和不确定结果的优先级决策，时间比较保留原精度。`deployment::next` 由状态和事件推导效果，`DeploymentCheckpoint` 保存阶段、待部署世代和退避期限，宿主和存储使用同一份规则。CLI 的工作量统计也调用库的续期准入，不重新解释重试字段。

`cli_storage::issuance::deployment` 保存文件 schema 与库检查点的显式转换；其 `configuration`、`session`、`checkpoint` 分别负责绑定配置、材料读取／发布和条件持久化。适配器持锁读取实际 `in_use`、完整绑定及前一检查点，调用库策略后再次比较快照并落盘；这些身份比较与文件约束属于存储，不是另一套业务准入。

账户换钥的 CA 确认、staged key 校验、Confirmed 恢复和本地 commit 都归 `AccountService`。CLI 负责选择算法、呈现确认并调用服务；Confirmed 恢复无需 CA 在线。

## 状态转换与证据归属

每条流程只持久化自己能证明的事实。恢复时从持久证据重新决策，不把上一次执行的临时许可带入本次执行。

| 流程 | 纯决策与测试入口 | 执行边界 |
|---|---|---|
| 账户注册、停用、换钥 | [account](../crates/aster_acme_core/src/account/transitions.md) | `AccountService`；换钥确认只补本地 commit |
| 签发、挑战通知、发布 | [issuance](../crates/aster_acme_core/src/issuance/transitions.md)、[workflow](../crates/aster_acme_core/src/workflow/transitions.md)、[publication](../crates/aster_acme_core/src/publication/transitions.md) | `IssueService`；延期允许新观察后重试，不证明未签发 |
| 吊销 | [revocation::next](../crates/aster_acme_core/src/revocation/transitions.md) | `RevocationService`；后一次请求被拒绝不能清除先前 pending |
| 部署、晋升 | [deployment](../crates/aster_acme/src/deployment/transitions.md)、[promotion](../crates/aster_acme_cli_storage/src/issuance/promotion/transitions.md) | 部署会话持锁提交；晋升预览和执行共用恢复计划 |
| ARI 查询 | [refresh::next](../crates/aster_acme_core/src/renewal/refresh/transitions.md) | `renewal::refresh`；失败响应也可能提供重查下限 |
| 续期退避 | [RenewalRetryState::next](../crates/aster_acme/src/issuance/retry/transitions.md) | `renewal::admission` 合并子申请证据；`issuance::retry` 仅在租约内更新前任 |
| 本地删除确认 | [removal::recovery::next](../crates/aster_acme_cli_storage/src/issuance/removal/recovery/transitions.md) | `CertificateRemoval` 复核标记，`--history` 仍走独立目录改名协议 |
| DNS 宿主派发 | [operation::dispatch::next](../crates/aster_acme_dns/src/operation/dispatch/transitions.md) | `RegisteredProvider`；厂商的单记录与 RRset [决策](design/dns-backends.md)不决定宿主写许可 |

不要把所有 `match` 都当作缺失的状态机。`IssueRecord::status` 和 `renewal::admission::evaluate` 是对同一时刻快照的分类，不自行写入；`core::machine` 从新观察选择订单、授权与挑战动作。CLI 的常驻清理范围 `CleanupScope::after` 是上轮报告的内存投影，重启即全量扫描；Webroot 的文件归属判断、监听器退避和交互确认属于适配器，不能证明 CA 已处理请求。吊销、部署与晋升的独立矩阵测试从实际转换结果生成 Markdown，见[验证命令](testing.md#s1-部署与晋升回归)。供应商内部决策保留各自的领域矩阵。

### 一次重启如何判断下一步

`Workflow::run` 先离线检查恢复资格、solver 方法和标识符；发现 CA 后由 `IssueService::check_execution` 核对账户身份与执行参数。`IssueService` 只用新订单观察决定是否提交固定 CSR。`IssueRecord::failed_unresumable` 与 `publication_cleanup_eligible` 分别决定删除和材料清理；`resume_candidate` 不替代其中任何一条规则。`RenewalSnapshot` 在租约下读取真实选择，`renewal::admission::evaluate` 同时检查前任和子申请。前台失败和准备失败通过 `RenewalRetryState::next` 算出同一种检查点，再由 `issuance::retry::persist` 写到前任。

`ValidationMethod` 和 `SavedSolver` 属于 `aster_acme_cli_storage::issuance`。CLI 通过可选 `clap` feature 复用 ID，按 `ChallengeKind` 选方法，构造 solver。厂商后端负责 DNS 决策，宿主执行器负责写许可；[ADPP 原文](rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md)仅定义外部进程边界。

## Challenge边界

`challenge::{dns01,dns_persist,http01,tls_alpn01}`分别拥有响应材料及派生约束，`ChallengeMaterial`只聚合具名类型。方法元数据准入、发布生命周期、账户证明要求和响应身份由`ChallengeKind`集中穷尽分发；纯`issuance::authorization`准备材料与检查点，`IssueService`负责持久化顺序和协议副作用。`create`保持方法无关；存储和CLI续期通过通用`retained_validation`快照携带长期材料，材料所有者判断发布范围，通用层不解析TXT。具体流程见[签发设计](design/issuance.md)。

## 当前能力

已实现账户注册/找回/联系人更新/停用/换钥，DNS-01人工验证、草案DNS-PERSIST-01首次人工配置及持续复用、HTTP-01人工/webroot/standalone、TLS-ALPN-01 standalone（均支持RFC 8738 IPv4/IPv6标识符），账户默认与显式`--profile`两级选择draft-ietf-acme-profiles，签发恢复、ARI及随机回退计划、前台单次/批量续期、账户／证书私钥签名吊销和多目标文件部署/reload。

`daemon run-once`与常驻`daemon run`都调用库的`maintenance::run_cycle`，由库按ARI刷新、到期续期、已配置部署重试的顺序查询候选并控制取消边界；CLI提供续期事务和reload执行回调。常驻循环不并发重叠，每轮完成后等待配置的间隔。CLI storage对每个data-dir提供跨进程daemon租约，证书级租约和expected_in_use重验保护daemon与人工renew/deploy竞争。验证实现准入及reload进程属于宿主能力，续期退避和部署重试准入属于库策略。内置与外部DNS provider共用`dns_provider`接入，Profile与操作见[DNS Provider](dns-providers.md)；内置Cloudflare已接入并通过真实DNS与Let's Encrypt production/staging验收（除DNS-PERSIST-01草案外全部challenge方法已走真实CA签发）；其他厂商adapter另行接入；IANA或RFC列出某种扩展不代表执行实现已接入。当前发行状态和能力以双语README、CHANGELOG及代码为准，历史测试记录只证明当时的验收范围。

## 详细设计入口

| 主题 | 详细契约 |
| --- | --- |
| 账户、换钥、确认与恢复 | [账户设计](design/account.md) |
| newOrder/ack/finalize、材料、webroot与临时监听器 | [签发设计](design/issuance.md) |
| 文件布局、查询、平台视图、部署发布 | [存储设计](design/storage.md) |
| 输出会话、HTTP池、panic与依赖策略 | [运行时设计](design/runtime.md) |
| 续期时间、ARI、吊销、删除与批量结果 | [证书生命周期](certificate-lifecycle.md) |
| 命令、交互、配置优先级与退出码 | [CLI契约](cli-contract.md) |
| 规范出处与尚未实现的扩展 | [IETF 规范索引](rfc-reference.md) |

开发者文档组织规则和验证入口统一见[文档索引](README.md)，不在本文追加每轮修改日记或复制测试结果。

预检所有权：aster_acme的precheck feature提供Runner/Check/Report，precheck-http提供HTTP实现；validation的precheck-caa和precheck-dns按需引入Hickory。CLI只负责预检时机和渲染，protocol只描述directory字段。禁用CLI预检不会改变ACME正式验证。


吊销使用独立`storage::revocation::RevocationSession`，只提供固定target与checkpoint；`RevocationAuthority`分开账户/证书公钥匹配策略，共用一个提交状态机。`crypto::JwsSigner`与`SoftwareSigningKey`不绑定账户业务，transport继续拥有jwk/kid、精确URL、nonce及badNonce；存储不执行CA请求，CLI确认和锁的编排不复制响应分类。托管CLI不要求证书有效期、CSR或另一种身份的密钥，外部证书可由嵌入者实现同一会话契约。
