# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

[English](CHANGELOG.md)

## [Unreleased]

### Added

- **Pebble 吊销、ARI、账户换钥、EAB 与续期场景（#152、#153）** — `cargo test -p aster_acme --features test-support --locked --test pebble` 现在挂载生成的 Pebble 配置（显式 `retryAfter` 5/3，可选 EAB 密钥），并覆盖账户 kid 与证书 JWK 两种吊销、Pebble 管理接口状态及精确 `alreadyRevoked`/无效签名 problem 分类；ARI 发现、未来窗口（当前时刻之外）与吊销后的立即窗口；账户 `keyChange` 换钥后新钥继续签发、旧钥被拒；EAB 缺凭证/有效/无效 HMAC 注册；同名续期准入与晋升、换钥算法续期且保留旧世代；CA Retry-After 轮询等待与持久化期限（门控 HTTP-01 应答器等待客户端观察到 pending 授权后返回，确定性保持授权 pending）；以及续期失败 `ca_retry_at` 记录与过期后恢复。

### Fixed

- **订单授权 URL 数组允许重排（#152）** — order 观察按集合比较授权 URL，接受数组顺序变化（RFC 8555 §7.4 允许服务器重排，Pebble 会故意打乱），URL 集合变化或 `finalize` 变化仍判为协议违规。
- **破坏性变更：挑战监听绑定（#157、#158）** — `cert issue -c standalone` 与 `-c tls_alpn` 将通配 `--listen-address`（`0.0.0.0` 和 `[::]`）展开为独立的 IPv4 与 IPv6 socket，IPv6 socket 强制 `IPV6_V6ONLY`。默认 `0.0.0.0` 监听因此同时绑定 IPv4 和 IPv6；同一端口的 IPv6 地址被其他进程占用时，即使 IPv4 可用，整次通配绑定也会失败，不再回退为仅 IPv4。可用地址族都在向 CA 确认挑战前完成绑定；其余绑定失败在确认前中止，宿主缺少的地址族跳过。Unix socket 设置 `SO_REUSEADDR`，重启窗口内可在 `TIME_WAIT` 期间重新绑定。非通配地址按原样绑定。
- **Loopback HTTP 传输边界（#161）** — `TransportOptions::allow_loopback_http` 的文档现在注明 `AcmeUrl` 本身已拒绝数字 loopback 字面量以外的明文 URL；新增测试固定 `insecure.example`、`localhost` 等明文主机被拒绝，而 `127.0.0.0/8` 与 `::1` 被接受。

## [0.1.0-alpha.5] - 2026-12-25

### Added

- **Pebble 端到端集成层（#53）** — `cargo test -p aster_acme --features test-support --locked --test pebble` 在 Docker 中以 Let's Encrypt [Pebble](https://github.com/letsencrypt/pebble) 测试 CA 运行库服务栈：真实 TLS 发现、注册、newOrder、challenge 触发、finalize 与证书下载，并覆盖确定性失败路径（强制的 badNonce 拒绝下有界重试且结果按 problem 分类；强制的授权复用）。transport 新增 `HttpPool::testing_with_trusted_certificates`，位于新的 opt-in `test-support` feature 之后：只追加测试限定的服务器信任根，证书与主机名校验全程开启；生产构建不启用该 feature，继续只使用平台信任根。测试需要 Docker，无 Docker 环境自动跳过；CI 在独立的 `e2e-pebble` workflow 中执行，不作为合并闸门。

- **世代晋升与恢复（#85）** — `aster_acme_cli_storage::issuance::promotion` 的预览和执行使用同一份恢复计划。`cert.toml` 决定选中的世代。恢复先核验制品与视图归属，再修复链接或副本并补完已提交世代的 `Promoting` 日志。新世代不得覆盖无法验证的视图。历史清理保留仍被 `.in_use.previous` 引用的世代。调用方取消等待不提前释放阻塞恢复任务的租约。平台及 alpha.4 兼容边界见[存储恢复](developer-docs/design/storage.md)。
- **部署检查点状态机 (#84)** — `aster_acme::deployment` 现在拥有单一显式转换函数 `next(DeploymentMachine, DeploymentEvent) -> Result<(DeploymentMachine, DeploymentEffect), DeploymentRefusal>` 与公开 `DeploymentMachine`（提供 `idle(checkpoint)` 与 `persisted()`；瞬态变体为 crate 私有，调用方无法构造已发布或重载中状态），`ReloadStarted::attempt` 为 `NonZeroU8`，进程启动前取消重载会恢复为已发布状态，从而重试退避只记录一次。`DeploymentCheckpoint` 以共享的 `backoff: aster_acme_core::retry::Backoff` 取代分开的 `retry_failures`/`retry_at`；`aster_acme_core::retry::retry_delay` 取代 `renewal_retry_delay_seconds`。`DeploymentIntent` 不再携带泛型快照，存储层改为比较观测绑定（`DeploymentSession::admits` 接收 `observed: &DeploymentBinding`）。新增 `DeploymentRefusal::{UncertainReload, RetryOverflow, Unexpected}` 与 `IssueError::Deployment(#[from] DeploymentRefusal)`；非法转换以 `deployment event does not apply to the current state` 失败。`aster_acme_cli_storage` 的 `DeploymentBinding` 持有 `checkpoint: DeploymentCheckpoint`，而 cert.toml 平铺格式与 JSON 形状保持逐字节不变（alpha.4 文件读入再写回字节不变；alpha.4 中无 generation 的非 configured 阶段会被判为损坏并指出 `generation`）。`DeploymentSession` 暴露统一的 `apply(DeploymentEvent)` 持久化入口，取代 `save_state`、`save_pending_generation`、`restore_checkpoint`、`schedule_retry`、`record_failure`、`check_attempted_generation`、`DeploymentBinding::checkpoint()` 与 `apply_checkpoint()`。CLI 报告类型 `DeploymentEvent` 更名为 `DeploymentLogEvent`；库的 `DeploymentEvent` 是状态机事件。`DeploymentEvent::GaveUp` 的兜底诊断由执行器传入；存储拒绝与会话世代或 reload 配置不一致的事件。`DeploymentPhase` 改用共享字符串枚举宏，JSON/TOML 取值不变。`queue_deployment` 在 reload 结果不确定时报 `IssueError::Deployment(DeploymentRefusal::UncertainReload)` 且不写盘；发布后取消的 reload 重试记录合并为一次写入。尝试进程启动前取消的 reload 现在会记录重试退避，而不是报错且不记录。reload 尝试编号按轮校验（新一轮或 reload 屏障后从 1 开始，已知失败后连续递增），取消的尝试恢复为已发布状态从而退避只记录一次，重复的 `GaveUp` 被拒绝。

- **清理旧的证书版本（#100）** — 每次续期都会新建一个版本，此前不会自动删除，同名证书到 1024 个后无法再续期。
  - daemon 现在为每份证书保留最近 5 个已签发版本（当前版本算在内），**删除更旧的版本及其私钥**。`config.toml` 的 `keep_generations` 设置数量（0–1024），`0` 关闭自动清理；没有这个键的旧配置按 5 处理。`run-once` 每次检查全部证书；常驻 daemon 在第一个成功的周期检查全部证书，之后只清理本轮续期成功的证书和上次没有清理完的证书。清理失败只写入周期报告（JSON 为 `cleanup`），不影响续期结果、重试时间和退出码。
  - `cert remove NAME --history --keep N` 保留最近 N 个已签发版本。确认前逐个列出将要删除的版本。
  - 行为变化：`--history` 不再删除仍被使用的旧版本，即吊销未得到确认、部署仍引用、未完成且未明确失败的申请正在续期，或 DNS 记录未清理的版本，并说明每个版本保留的原因（JSON 为 `retained`）。此前只要有一个版本的 DNS 记录未清理，整次 `--history` 都会被拒绝。
  - 行为变化：`--history` 中断后不再用 `.removing` 锁住证书；续期照常，下一次清理删完剩余文件。
  - 库 API 破坏性变更：`RemovalScope::History` 改为 `RemovalScope::History { keep: NonZeroUsize }`；新增 `CertificateRemoval::retained()`、`RetainedGeneration` 和 `RetainedReason`。

- **续期更换证书密钥算法（#72）** — `cert renew NAME -k/--key-type` 显式更换托管证书的密钥算法。算法不同时像 `--now` 一样立即签发新世代；指定当前算法时仍按已保存续期时间判断，除非同时给出 `--now`。未确认的吊销、CA Retry-After 和结果未知的上次尝试仍会拒绝请求。新世代按所选算法生成，旧 `in_use` 世代保留各自记录的算法、key/CSR 与产物。`cert.toml` 只在新证书完整校验并晋升为 `in_use` 时（同一次写入）采用新算法；中断的换算法续期即使不带 `-k` 也按其自身算法恢复（失败尝试的本地退避期内需加 `--now`；daemon 在证书到期后恢复）；若其订单先过期，这次更换作废，续期继续沿用原算法。续期启动日志显示新算法，算法变化时同时显示上一代算法。存在不同算法的未完成续期时拒绝换算法请求（同算法则恢复该未完成续期），该拒绝不计为续期失败；`--all`、daemon 和普通到期续期仍沿用已保存定义。`badCSR` 拒绝按原样保留在该世代上且不再恢复；由于 `cert.toml` 从未改变，之后的自动续期无需干预即沿用原算法。其他明确 4xx 的 finalize 拒绝会在同一订单上重试，直到订单失效或过期，之后同样回到原算法。续期 CSR 被拒时提示改为 `cert renew NAME -k`，首次签发仍提示新建 `cert issue`。库 API 破坏性变更：`renewal::admission::request` 与 `renewal::admission::existing` 增加显式算法参数（`Option<KeyAlgorithm>`），由库统一判定“换算法视为提前请求”和 `AdmissionError::KeyAlgorithmConflict`。

### Changed

- **共享 Forge crate 改回已发布的临时 alpha 版本** — `aster_forge_http`、`aster_forge_utils`、`aster_forge_panic`、`aster_forge_process` 使用 `=0.1.0-alpha.5`，`aster_forge_macros` 使用 `=0.1.0-alpha.2`，`aster_forge_test` 使用 `=0.1.0-alpha.6`；`testcontainers` 随其要求升级到 0.29（bollard 0.22），并移除 AsterForge git revision 锁定和 `deny.toml` 的 git 源放行。这些临时 Forge alpha 版本提供固定 revision 所提供的共享行为，直到 Forge 0.1.0-beta.1 发布。

- **Cloudflare ADPP 示例 0.2.0（回执破坏性变更）** — TXT 标记使用完整发布身份，返回绑定 zone 的不透明回执，拒绝借用其他发布的同值记录。清理复核远端记录及其备注，不凭旧版裸记录 ID 删除。[升级前核对未完成发布](examples/dns-providers/README.md)。内置后端和 ADPP v1 字段不变。

- **续期重试 API（破坏性变更）** — `RenewalRetryState::after_failure` 改为 `RenewalRetryState::next(previous, RenewalFailure { occurred_at, ca_retry_at, blocked_reason })`，不改变签发日志格式。

- **签发生命周期（破坏性变更，#86）** — 升级前备份数据目录。CLI 可读取 v0.1.0-alpha.4 的 `operation.toml`，读取本身不改写文件。下次保存改写为版本 2，alpha.4 无法打开。不要让新旧版本共用同一目录。
  - Rust 与 `cert show/issue/renew --json`：`IssueRecord.lifecycle` 取代 `phase`、`new_order_intent_saved`、`creation_failure`、`order_url`、`finalize_submitted` 和 `finalize_rejection`。用 `lifecycle.order_url()`、`failure()`、`finalize()` 和 `record.status(now)` 代替 `IssuancePhase` 和分散标志。`AuthorizationRecord.publication` 取代 `publication_id`、`publication_plan`、`publication_receipt`、`cleanup_pending`。清理后保留 ID 与回执，移除路由。`PublicationLifetime` 移至 `aster_acme_core::publication`。
  - `machine::order_action` 改用 `lifecycle.finalize()` 返回的 `issuance::FinalizeState`，不再接受 `workflow::SubmissionState`。匹配 `IssuanceState` 和 `FinalizeOrigin` 时需处理 `FinalizeDeferred`。签发日志和 CLI JSON 使用 `lifecycle.state = "finalize_deferred"`。
  - `IssueSession::complete` 接收 `Promoting`，适配器须先选中世代，再调用 `record.committed()` 并保存 `Completed`。`IssueError` 新增 `Transition` 和 `Acknowledgement`。`RenewalFailure`、`RenewalRetryState`、`AdmissionError::Uncertain` 以 `BlockedReason` 取代自由文本，JSON 使用 `new_order_location_missing`、`new_order_outcome_unknown` 或 `retry_deadline_overflow`。
  - 存储 API 的 `CatalogObservation.lifecycle` 取代 `phase`。生命周期携带 HTTP 证据，`CatalogObservation` 和 `SlotObservation` 不再实现 `PartialEq` 或 `Eq`。
  - `cert list` 与恢复共用响应分类：除 408/429 外，无 Problem 的 4xx 为结果未确认，带 Problem 的 4xx 为拒绝。订单无效和授权失败优先于本地过期。保存 Location 后即使还没有可解析的订单正文也显示授权阶段。调试日志只显示生命周期名称，不输出其内容。

- **账户生命周期和存储（破坏性变更，#87）** — 升级前请备份数据目录。CLI 只读打开 v0.1.0-alpha.4 的 `account.toml` v1 不会改写文件；下次保存写入 v2（`[account.lifecycle]`），**alpha.4 无法再读取**。未知版本和缺少 URL 的已注册 v1 账户会报错并点名 `account.toml`。账户 CLI 输出和退出码不变。
  - Rust：`AccountRecord.lifecycle` 取代 `state`、`account_url`、`deactivation` 和 `key_rotation`，用 `lifecycle.url()`、`lifecycle.rotation()` 读取。`LocalAccount` 同样以 `lifecycle` 取代三个状态字段。`last_status` 仍是独立的 CA 观察。`account_action` 改接收操作、生命周期引用和可选状态引用。`account::next` 取代 `observed_deactivation`，删除 `AccountRecordState`、`DeactivationState`。`AcmeAccount.recovery: Recovery` 取代 `recovered: bool`。`AccountError::IdentityMismatch` 携带 `MismatchKind`，新增 `AccountError::Transition` 和 `AccountStateError::Unexpected`，区分内部错误与非法 CA 响应。

- **新签发证书默认使用 ECDSA P-384 密钥（#67）** — `cert issue` 不带 `-k/--key-type` 时，生成 `ecdsa-p384` 密钥，不再是 `ecdsa-p256`，依据是 Let's Encrypt 2026-12-03 的建议。只影响新签发：已保存的证书按原算法续期，未完成的请求用原有固定密钥恢复，所有显式 `-k` 取值照旧可用，账户密钥仍默认 `ecdsa-p256`。未完成的 `ecdsa-p256` 请求不再匹配不带 `-k` 的同一条 `cert issue` 命令，因此 `--if-similar-order` 找不到它；请用 `cert issue --resume NAME` 继续，或加上 `-k ecdsa-p256`。

- **续期时说明之前没有完成的换算法（#101）** — `cert renew NAME -k <算法>` 没有签出证书且已无法恢复时，之后的续期会回到原算法。`cert renew` 和 daemon 现在都会在 `Renewing <名称> with <算法>` 旁边输出一行，例如 `web: key change to ecdsa-p384 was not completed (order expired); renewing with ecdsa-p256. Run 'cert renew web -k ecdsa-p384' to retry.`。库破坏性变更：`RenewalPreparation::Ready(session)` 改为 `RenewalPreparation::Ready { session, keys }`，新增 `renewal::key_history::{KeyHistory, AbandonedKeyChange}`；`IssueRecord::not_resumable` 返回新增的 `issuance::NotResumable`，说明请求为什么不再恢复。

- **错误在发生处带类型（#79）** — CLI 的提示和文案全部按错误类型选择，不再比对文本，库里也不再出现 CLI 用语。可见变化：CA 响应违反 RFC 8555 时显示 `CA <order|authorization|challenge|finalize|certificate|renewal information|directory|account control proof> response is not RFC 8555 conformant: <检查项>`，提示稍后恢复已保存的请求（HTTP 状态不符改为 `unexpected HTTP status`，不再是 `newOrder must return HTTP 201` 之类）；IP 标识符选了 DNS 方法显示 `DNS-01 cannot validate IP identifiers.`，提示改用 HTTP-01 或 TLS-ALPN-01 方法；solver 或链选择器违约有自己的文案和提示；保存的验证设置不可用显示 `validation publication failed: validation configuration <设置项> is invalid: <检查项>`，写明保存的设置项（如 `solver_config.root`）；方法无法发布的挑战材料显示 `validation publication failed: challenge material for <目标> cannot be published: <检查项>`，写明 DNS 记录、HTTP-01 URL 或 TLS-ALPN-01 标识符；本地失败（如生成 TLS-ALPN-01 密钥）显示 `validation publication failed: validation publication for <目标> failed locally: <步骤>`，提示重试或恢复；webroot 失败在文案和提示中都写明失败的路径；保存的 DNS provider profile 无效，或新请求的 `--provider` 不存在，显示 `cannot load DNS provider profile '<名称>'` 并给出该 profile 的提示；各有提示；`-c`/`--webroot`/`--listen-address`/`--provider`/`--dns-target` 的参数错误不再附带 `cert show` 提示；CA Retry-After 拒绝改为 `CA Retry-After has not elapsed; an immediate renewal cannot bypass it`，提示中写明 `cert renew --now`；daemon 的 JSON 报告（`daemon run --json` 与 `daemon run-once --json`）的 `ari` 条目中，网络失败显示 `ACME network request failed: <timed out|connection failed|request failed>: <原因>`，不含请求 URL，原因包含底层的 DNS、TLS 或 I/O 错误（其他命令仍显示 `The CA request timed out.` 和 `Could not connect to the CA securely.`）；CA 下发的证书未通过检查属于 `certificate` 响应违约，已保存的证书未通过检查属于已保存文件损坏；手动确认的回答过长属于确认提示失败，不再是输入无效；自动分配证书名称连续冲突 16 次后放弃，并报告最后一个已被占用的名称；CAA 预检警告写明失败的步骤（`DNS lookup failed` 或 `name validation failed`）；DNS provider 失败沿用 #94 的上下文单次渲染。所有存储锁（账户、证书、provider 注册表与 profile、daemon、部署归属、配置）统一等待固定 5 秒（#98）。库破坏性变更：`IssueError::InvalidProfile(String)` 改为 `IssueError::Profile(ProfileError { requested, advertised })`；新增 `IssueError::{ProtocolViolation(ViolationKind, &str), IdentifierKindMismatch { method }, SolverContract(&str), AccountStore(AccountStoreError)}`，`IssueError::Store` 改为承载 `CertStoreError`（见 #80）；`From<AccountStoreError> for IssueError` 把租约争用映射为 `LeaseUnavailable(LeaseKind::Account)`；新增 `AccountStoreErrorKind::KeyMissing`，`AccountStoreError::lock_unavailable` 由 `AccountStoreError::new(kind, message)` 取代；新增 `LeaseKind::DeploymentConfiguration`；新增 `PublicationError::{Configuration { field, detail }, Material { target, detail }, Runtime { target, detail }}`，`PublicationError::Webroot` 携带 `path`；新增 `ValidationRequirement::target`，给出材料发布的位置；`issuance::certificate::{validate, validate_integrity, artifacts, leaf_der, parse_san_address}` 与 `issuance::chain::chain_identity` 返回新的 `CertificateError`，不再返回 `IssueError`；删除 `ChainCandidate`，`ChainSelector::select` 接收 `&[ChainIdentity]`（下标 0 为 CA 默认链）；`IssueError::ChainUnavailable::available` 与 `IssueEvent::ChainCandidatesObserved::available` 改为 `Vec<ChainIdentity>`，`IssueEvent::ChainSelectionUnavailable` 用 `reason: ChainFallbackReason` 取代 `ambiguous: bool`；删除 `ChallengeKind::name()`（大写展示名）：`as_str()` 给出 wire 标签（`dns-01`），CLI 显示时转大写；删除 `aster_acme_core::caa::Request::wildcard`，`caa::evaluate` 接收请求的标识符；`TransportError::Network` 改为承载 `NetworkFailure { kind: NetworkFailureKind, detail }`，不再是 `reqwest::Error`；`precheck::Failure::Unavailable` 承载 `Unavailability`，`Failure::LookupFailed` 承载 `{ cause: LookupCause, detail }`，`aster_acme_validation::caa::LookupError::new` 需要传入原因类别；`CliIssueStore::new`、`CliAccountStore::open`、`ProviderProfileStore::new`、`DaemonLease::acquire`、`toml_file::update` 与 `toml_file::load_or_create` 不再接收锁超时参数。

- **证书存储错误带类型（#80）** — 证书存储失败不再一律显示 `Could not access certificate storage: …` 加 `--data-dir` 提示，而是显示 `certificate storage failed: <原因>`，原因中写明相对 `--data-dir` 的文件或目录（如 `certs/<名称>/cert.toml`）、账户或部署名，并按类型给提示：`in_use` 或部署被并发修改（先 `cert show` 再重试）、账户不活跃、外部 DNS 清理待处理（`provider cleanup`）、世代或部署数量上限、请求或部署不存在、上次删除未完成（检查文件后删除 `.removing` 标记，再重跑 `cert remove`）、`in_use` 版本未完成或已吊销而无法部署（`cert issue --resume`）、部署定义被拒（`cert deploy update`）、缺少 PKCS#12 密码来源、部署目标失败、部署集被部分替换（未执行 reload）、托管文件或其所在目录权限不安全（写明要修的是哪一个），以及已保存 journal 中的发布 TTL 为 `null`（修改该字段）。只有托管文件缺失、损坏、无法读取、I/O 失败、PKCS#12 编码失败和存储任务失败保留 `--data-dir` 提示。`in_use` 版本在磁盘上缺失时显示 `certs/<名称>/cert.toml selects generation <ID>, which is missing`，密钥/CSR 清单不匹配、在另一个账户 URL 下续期、定义保存的名称与目录不符按文件损坏报告，不再算作并发修改。部署配置锁争用属于租约等待（`deployment configuration execution lock is unavailable: lock wait timed out`），不再是存储失败。替换托管文件时，目标是链接或不是普通文件会被拒绝。存储层文案不再出现 CLI 命令或选项。库破坏性变更：新增 `aster_acme::storage::issuance::CertStoreError` 及 `StaleState`、`StoreLimit`、`StoreEntry`、`StoreFile`、`DeploymentStage`；每个变体都携带位置（`path`、`account` 或 `deployment`），`NotDeployable` 表示 `in_use` 版本未完成或已吊销，`InUseMissing` 写明磁盘上缺失的被选中版本，`PartialDeployment::cause` 为 `Box<CertStoreError>`；删除 `aster_acme_cli_storage::account::StorageError`；`aster_acme_cli_storage::state_file::{read_private, atomic_write, ensure_directory, prepare_directory}` 返回 `FileError { NotFound, TooLarge, Unsafe, UnsafeDirectory, Io }`。
- **Cloudflare 改用共享单记录生命周期，DNS API 错误只分类一次（#94）** — Cloudflare 与阿里云 DNS、DNSPod 使用同一个发布状态机。可见变化：自动发现 zone 仍按候选名精确查询（`GET /zones?name=<候选名>&status=active`），从完整发布目标逐级缩短到二级域名，但同一名称返回两个 zone 时改报 `zone_ambiguous`，返回名称不符的 zone 时改报 `internal_error`，两者原先都是 `record_conflict`；创建后先按 ID 读回记录再保存回执，回执因此记录实际 TTL（Cloudflare 自动 TTL 1 记为 300）；Cloudflare 错误改按所有内置后端共享的分类表处理：`success: false` 的错误正文证明请求被拒绝，其他 4xx 状态映射为 `internal_error`（原为 `record_conflict`），没有 `Retry-After` 的 429 保存共享的 60 秒重试下限。DNS provider 错误的上下文只渲染一次，形如 `<code>: <message> (owner: …; API request: …; HTTP …; provider code: …; request ID: …)`，只显示标识符形态的值。所有单记录后端都先构造好写请求，再保存写入意图，构造失败时不会留下意图。这类失败按来源报告：用户可修正的配置问题在操作开始时报 `invalid_request`；与 DNS 服务不符的已保存状态（各后端现在像检查已保存记录 ID 一样检查已保存 zone ID，DNSPod 的 ID 须在其整数范围内）在操作开始时作为 `internal_error` 拒绝，自身请求结构编码失败同样报 `internal_error`；本地随机源不可用报 `internal_error`。本地产生的失败（运行时拒绝的配置、随机源、不变量被破坏）在发布可能已写入 DNS 之后报副作用 `unknown`，之前报 `none`；由 DNS 服务应答证明的失败保持应答给出的副作用。清理回执中的记录 ID 与 DNS 服务不符时，改报不变量被破坏，不再是 `invalid_request`；华为 RRset 描述放不下发布标记时，作为 `record_conflict` 拒绝，不再是 `invalid_request`。其中部分情况此前报 `invalid_request`。库 API 破坏性变更：`aster_acme_dns::operation::OperationError` 新增 `Local(LocalFailure::{Configuration, Runtime})`。阿里云 DNS 只在即将创建记录前读取 zone 的 TTL 下限（`DescribeDomainInfo`），不再每次启动都读：恢复后记录已存在的发布、以及所有清理，都少一次请求。0.1.0-alpha.4 写出的 Cloudflare 发布检查点（`{"<phase>": true, "zone_id"?}`）在恢复时转换，zone 重新解析且必须保持已保存的 ID。宿主 runner 为每个发布级失败标出该发布的 DNS owner（最长 254 字节，与 DNS 名一致），内置与 ADPP provider 一致；ADPP wire 不携带 owner，嵌入方自带的外部 provider 已填写的 owner 保持不变。库 API 破坏性变更：`aster_acme_dns::ProviderError` 新增 `owner`、`http_status`、`api_operation`、`request_id`，用 `ProviderError::new` 构造；`ProviderExecution` 新增 `expired`、`sleep_until`、`run`；`aster_acme_dns::routing` 新增 `zone_contains`、`longest_zone` 与 `ZoneMatch`；删除 `aster_acme_dns_builtin::provider::vendors::cloudflare::{Cloudflare, CloudflareConfig}`（通过注册表配置后端）。
- **华为云检查点每个事实只存一份，发布由一张决策表决定（#95）** — 华为发布检查点改为 `{project_id, zone?, phase}`；基于观测到的 RRset 的决策是一张纯函数表；已确认的清理写入单独保存为一个阶段，写入后中断的清理在恢复时报告 `removed`，不再是 `already_absent`。0.1.0-alpha.4 写出的检查点（带 `resolved_project_id` 的七种 `phase` 变体）在恢复时转换。非 0 的请求 TTL 在华为文档范围 1–2147483647 内原样发送，此前会被抬到至少 300。IAM 项目发现改用 IAM 全局端点 `iam.myhuaweicloud.com`（全部 IAM API 都可调用），不再维护区域端点表。库 API 破坏性变更：`aster_acme_dns::CleanupStatus` 派生 `Serialize`/`Deserialize`（`removed`、`retained`、`already_absent`）。
- **DNS 后端 API：单一 `configure`、类型化请求类别、精简回执与不变量错误（#96）** — `DnsBackend` 只保留 `descriptor()` 和一个 `configure(&BackendSettings) -> Configured { binding, implementation }`；注册表只检查一次配置版本和 settings 类别，`ProviderRegistry::bind` 返回要保存的 `Binding`，`ProviderRegistry::provider` 与 `check` 与已保存的 binding 比较，CLI 不再自行比较。`BackendConfig` 改为 `{ version, settings: BackendSettings::{Native { custom }, External { executable, args } } }`，provider profile TOML 不变。`HttpRequest::mutation: bool` 改为 `kind: RequestKind::{Read, Mutation}`。`PublicationReceipt` 只保留 `record_id`、`effective_ttl_seconds`、`ownership`，`CleanupRequest` 去掉 `publication_id`：路由以已保存的发布计划为准。读取 0.1.0-alpha.4 写出的签发 journal 时，逐条核对回执中的 `record_name`/`cname_chain` 与计划一致后丢弃；不一致则拒绝该 journal。provider 状态机破坏自身不变量时返回 `OperationError::Invariant`，宿主报告为 `internal_error`，可能已写入 DNS 时副作用为 `unknown`，尚未写入时为 `none`；不再报成无副作用的 `invalid_request`。ADPP 的 `status`、记录 `type` 和 `action` 改为封闭枚举，wire 字节不变；未知 status 仍为 `response_invalid`。库 API 破坏性变更：`ProviderRegistry::provider` 需要传入已保存的 `expected: &Binding`，它与 `check` 返回 `BindingError::{Configuration(ProviderError), Changed}`；`BackendConfig` 不再实现 `Serialize`/`Deserialize`，`BackendDescriptor` 不再实现 `Serialize`（`provider backends --json` 仍保留 `executable` 字段，由变更模型推出）；新增 `aster_acme_dns::Interrupted`；删除 `DnsBackend::{validate, binding, create}`、`BackendDescriptor::executable`、`MutationModel::ConditionalRrsets` 与 `aster_acme_dns_adpp::MAX_RECORDS`（改用 `operation::MAX_PUBLICATIONS`）；`ProviderOperation::advance` 与 `OperationFactory::start` 返回 `OperationError`；`aster_acme_dns_adpp::wire::{RecordData::record_type, RecordResult::status}` 改为 `RecordType` 与 `RecordStatus`。
- **共享 helper、类型化标识符与 CLI 参数载体（#93、#97、#98、#108）** — 内部去重，可见影响如下：
  - 部署 ID 与账户名、provider profile 名使用同一规则，DOS 设备名（`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`，不分大小写）不再能作为部署 ID。
  - `daemon run-once` 与 `daemon run` 与其他命令一样解析 HTTP 设置：非法 `--user-agent` 在启动时按同样的错误拒绝，不再被 ARI 查询直接使用。
  - `--ca` 填写非法值时改为 clap 标准报错并列出可选值（与 `--key-type`、`--sign-with` 一致），不再是 `Unknown CA; choose letsencrypt, zerossl or google.`。
  - 保存的密钥算法、challenge 类型、证书链回退原因、续期时间来源或 CA 预设不是已知值时，报错由 serde 的 `unknown variant` 改为 `<Type> must be one of: …`。所有已保存的值字节不变。
  - 内置 DNS provider 不再把 publication ID 限制在 90 个字符。Cloudflare 按记录 comment 的 100 字符上限检查整个标记；阿里云仍限制备注 50 字符，华为云仍限制描述 255 字节。
  - provider 命令的 JSON 输出、`cert.toml`、journal 与 ADPP 消息不变。

  库 API 破坏性变更：
  - 新增 `aster_acme_dns::PublicationId`（及 `InvalidPublicationId`），RFC 0001 publication ID 只在构造时校验一次；`aster_acme_dns` 的 `DnsRecord`、`CleanupRequest`、`CleanupResult`、`PresentResult`，ADPP 的 `RequestRecord`、`RecordResult`，`aster_acme::solver::{ChallengePublication, PublicationPlanUpdate, PublicationReceiptUpdate}` 与 `AuthorizationRecord::publication_id` 改用该类型，`solver::CleanupResult::completed` 改为 `Vec<PublicationId>`。
  - `aster_acme::solver::ExecutionContext::run` 成为唯一的取消/期限竞速入口。
  - `IssueRecord::initial`、`IssueRecord::definition_identity`/`generation_identity`（`DefinitionIdentity`、`GenerationIdentity`）与 `AccountRecord::pending` 负责构造与比较记录，存储不再逐字段手写。
  - 新增 `aster_acme_core::local_name::{LocalId, AccountName, ProviderName, DeploymentId, InvalidLocalId, LocalIdKind}`；删除 `aster_acme_cli_storage::account::valid_account_name`。
  - `aster_acme_core::renewal::{renewal_action, renewal_decision, retry_admission}` 改收 `AriEndpoint`、`PendingRenewal`、`RetryEvidence`，不再收布尔值。
  - `KeyAlgorithm`、`RevocationSigningMethod`、`directory::Provider`、`ChallengeKind`、`SignatureAlgorithm`、`ChainFallbackReason`、`RenewalSource` 改为 `str_enum!` 类型：`name()`（展示名 `ChallengeKind::name()` 除外）与 `from_name()` 由 `as_str()` 与 `FromStr` 取代，`ALL` 改为 `&'static [Self]`。`WireIdentifier::kind` 改为保留未知类型的 `wire_enum!` 类型 `IdentifierType`。`EabHeader::alg` 改为新类型 `MacAlgorithm`。
  - 续期时间取随机数失败报 `CryptoError::Randomness`；续期证书元数据改由签发的叶证书解析器读取，`issuance::certificate::leaf_der` 拒绝重复扩展。
  - `aster_acme_cli_storage::issuance::ProviderSolverId` 由携带所引用 provider profile 的 `SavedSolver` 取代。`SavedSolver::DNS_PROVIDER_ID` 改为 `aster_acme_cli_storage::issuance::ValidationMethod::DnsProvider.as_str()`。CLI 启用可选的 `clap` feature 直接用同一枚举解析参数。七种 solver ID、`cert.toml` 格式和 provider 报告 JSON 不变。

- **续期准入、各操作入口与同一概念的类型各只保留一份（#81、#88、#89）** — 续期准入、签发与存储入口、ARI 刷新和执行期限各只有一处实现。可见变化：
  - CA 目录未通告 `renewalInfo` 时，签发或续期完成时保存的下一次 ARI 检查时间（`next_check_at`）推迟六小时，与 daemon 的 ARI 阶段一致，不再在下次运行时立即重查。`last_checked_at` 不变，不会被当成一次成功的 ARI 查询。
  - daemon 与 `cert renew --all` 判断证书是否到期时，与续期本身使用同一规则，并且看该证书的全部世代：可恢复的未完成续期（例如 `cert renew --now` 失败后留下的）在本地退避结束后即被恢复，不再等到已保存的续期时间；被结果未知的上次续期或 CA Retry-After 阻塞的证书不再被选中，也不再每轮都报一次失败。某张证书的已保存状态无法读取时，作为独立失败项报告，不再让整个维护周期失败（#126）；`cert renew --all` 把这类证书记为一项失败并继续。`cert show --json` 与 `cert list --json` 的 `renewal_due` 采用同一含义，因此也会反映退避与未完成续期，不再只比较续期时间。`cert list`（文本与 JSON）把无法读取的证书显示为带错误的一行（JSON 中为 `{"name", "error": {"message", "hint"}}`），不再让整条命令失败，`cert renew --all` 也把这类证书记为一项失败并继续处理其余证书；`cert list` 现在读取每张所列证书的全部世代，耗时随历史线性增长（每张证书最多 1024 个世代）。
  - 续期在判断是否到期之前先检查证书定义及其账户。账户以同名重建、或定义与世代不再一致的证书，即使尚未到期，`cert renew` 与 `cert renew --all` 现在也会失败：结果为 `failed`、退出码 1，不再是 `not_due` 与 0。`cert renew --all` 的开场提示在不做任何修改的前提下执行同样的检查，并为这类证书追加 "N cannot be renewed (see results)"；本地账户缺失也计入其中，已保存状态无法读取的证书会连同错误一起列出。上一次签发恰好在 catalog 提交后崩溃的证书，按运行时先完成该下载后的结果提示。
  - 已保存请求的 solver 属于其他挑战方法，或验证材料指向其他标识符时，在任何 CA 请求之前拒绝，不再等到目录发现之后。
  - 证书提交之后，若刷新后的续期计划保存失败，只记录日志，不再把这次签发变成失败。
  - 手动 `cert deploy` 仍然没有时间期限，只有取消能结束它。签发、续期、恢复与 daemon 部署重试仍受 `operation_timeout` 限制；`provider cleanup` 仍使用固定 300 秒期限。
  - journal 字节不变：已保存的 `validation_requirement` 表与 v0.1.0-alpha.4 写出的完全相同，alpha.4 journal 直接读取。已保存的 HTTP-01 条目若 URL 或路径与其 token、标识符不符，现在按损坏的 journal 拒绝，不再拿去发布。
  - 续期失败是否计入退避改由库判定，不再由 CLI 判定，结果与之前相同：用户取消、租约争用和被拒绝的换算法请求不计入；其余失败（包括本地账户缺失）计一次并推迟下一次尝试。退避恰在续期被准入时写入，因此每次尝试都会重复的失败在每个退避周期只计一次，包括在已保存续期时间之前恢复的未完成续期。

  库 API 破坏性变更：
  - `aster_acme_core::renewal::RenewalTiming { Scheduled, Now }` 取代 `renewal_decision`、`retry_admission`、存储重试检查点与 `RenewalRequest` 中的 `immediate: bool`。
  - `renewal::admission::evaluate(&Generation, &[IssueRecord], RenewalTiming, Option<KeyAlgorithm>, now) -> Result<RenewalAdmission, IssueError>` 是唯一的准入规则，删除 `admission::request` 与 `admission::existing`。`renewal_due(&Generation, &[IssueRecord], now)` 恰好在对同一组世代按计划调用 `evaluate` 会开始或恢复续期时为真，`refresh_due` 改为接收 `&Generation`。`admission::preparation_failure(&IssueRecord, &RenewalAdmission, now)` 接收为失败请求求得的准入结果，只为被准入的尝试写检查点；`CliIssueStore::record_renewal_preparation_failure` 改为接收请求而非时机。新增 `AdmissionError::NotInUse`、`AttemptOutcome { Counted, NotCounted }` 与 `IssueError::attempt_outcome()`。
  - `issuance::Generation { record, selection: Selection, deployments }` 取代 `IssueRecord::is_in_use` 与 `IssueRecord::deployment_count` 快照（二者从不写入 journal）。`IssueStore::query` 返回 `Vec<Generation>`；`IssueQuery::matches(&Generation, &[IssueRecord])` 接收该证书的全部世代，`IssueView::project` 接收世代。
  - `Workflow::run(identity, session, solver, execution, advice: Option<&dyn OrderAdvice>)` 是唯一的签发入口；删除 `IssueService::run` 与 `run_with_precheck`，预检阶段实现 `OrderAdvice`。
  - `IssueStore::renew(name, &RenewalRequest, account) -> RenewalPreparation` 取代 `prepare_renewal`；返回 `Box<dyn ObservationSession>` 的 `IssueStore::observe` 取代 `open_observation`，`IssueSession` 继承 `ObservationSession`。删除 `IssueSession::record`：`ObservationSession::generation()` 是唯一的读取入口，调用方取 `.record`。新增 `CliIssueStore::renewal_snapshot(name) -> RenewalSnapshot`：一张证书的定义与全部世代一次读出，提供 `generations()`、`due(now)` 与 `preview(&RenewalRequest, &AccountRecord, now) -> RenewalPreview { Due, NotDue }`。到期查询、`renew`、退避检查点、`cert show` 与 `cert list` 都从它判定。
  - `renewal::refresh::RefreshCycle::refresh(&dyn ObservationSession, execution)` 是唯一的 ARI 刷新入口，删除 `RenewalService`。`maintenance::Outcome` 为 `Refresh(RefreshStatus) | Failed | Cancelled | NotStarted`，`maintenance::run_once` 改为私有（使用 `run_cycle`），`AutomaticTasks` 接收 `Vec<Generation>`。
  - 删除 `ValidationRequirement`：`ChallengeMaterial` 即保存的验证材料，新增 `ChallengeError::InvalidHttp01Url`。`RemovalScope::preview_query` 是持删除租约之前唯一的快照查询；`All` 范围每个证书名只列一条。
  - 恢复与就绪结果统一为 `PublicationReport<T> { outcome, receipts, retry_at }`，配合 `ReadyOutcome`（取代 `ReadyResult` 与 `RestoreResult`）。`ChallengeSolver::cleanup` 返回 `CleanupOutcome { completed, failure, retry_at }`，不含回执：清理从不创建记录。DNS 发布移到通过 `ChallengeSolver::dns_publication()` 取得的 `DnsPublication` 子 trait；提供它的 solver 必须返回回执，因此不再单设回执策略，其他 solver 返回的回执以 `IssueError::SolverContract` 拒绝。
  - `ExecutionContext::deadline` 由 `Instant` 改为 `solver::Deadline { At(Instant), Unbounded }`，提供 `expired`、`at_most` 与 `reached`。`Unbounded` 表示只有取消能停止本次调用。`HttpPool::check_http_challenge` 改为接收 `Deadline` 而非 `Duration`，预算耗尽时报网络超时而非返回 `false`；无期限检查依赖调用方自己的预算，例如预检 runner 的阶段超时。CLI 的 DNS provider solver 收到无期限上下文时以 `IssueError::SolverContract` 拒绝，因为 provider 进程需要有限的期限。

- **AsterForge 改为锁定 git revision（#68、#69、#70）** — 全部共享 Forge crate（`aster_forge_http`、`aster_forge_utils`、`aster_forge_panic`、`aster_forge_macros`、`aster_forge_process`）改为来自同一个 AsterForge git revision，不再使用已发布的 alpha 版本；AsterForge 0.1.0-beta.1 发布到 crates.io 后改回精确版本。HTTP 客户端不再在运行时选择 TLS 后端：rustls 与 AWS-LC provider 由 workspace 中 `aster_forge_http` 的 feature 在编译期选定，依赖图中只保留一个 rustls crypto provider。reload 输出流读取失败时报告 I/O 错误类别（例如 `[output read failed: broken pipe]`），不再输出错误全文。代码中不再直接读取 `std::time::SystemTime::now`：CA 轮询调度用同一次墙钟读数计算 `Retry-After` 日期的等待时间，DNS provider 的 `Retry-After` 日期按 `time` 时钟计算。`chrono` 经由 `aster_forge_utils` 重新进入依赖树；AsterACME 自身代码仍只使用 `time`。库 API 破坏性变更：HTTP 客户端配置被拒绝时报 `TransportError::ClientConfiguration`，不再是 `TransportError::Network`；`wire_enum!` 协议枚举（`ProblemKind`、`AccountStatus`、`OrderStatus`、`AuthorizationStatus`、`ChallengeStatus`、`WireChallengeKind`）不再能转换为 `String`，改为提供借用的 `as_str()` 与 `Display`。

- **所有变更类请求统一一种结果分类（#82）** — 换钥、吊销、联系人更新、停用账户、newOrder、挑战确认和 finalize 现在用同一张表判断 CA 的答复：任意 2xx 为接受；带 ACME problem 文档的 4xx(408/429 除外)为明确拒绝；408 和 429 表示"稍后再试";不带 problem 的 4xx、3xx、5xx 以及发送后连接中断为结果未知；什么都没发出去的失败不改变任何状态。行为变化：
  - 换钥收到 403 或 404 problem 现在是明确拒绝：清除待定的换钥，可以重新执行 `account rotate-key`。此前只有 400 和 409 会清除。
  - `account remove --deactivate` 在请求没能发出(例如取不到 nonce)时不再留下待定的停用；CA 明确拒绝时账户回到原来的状态，不再作为结果未知被阻塞。
  - newOrder、挑战确认和 finalize 在发送前一刻才保存"已提交"标记，准备请求时失败不再让证书申请卡在结果未知。
  - 不带 ACME problem 文档的 4xx 响应(例如来自代理)一律视为结果未知。`cert remove --failed` 不再把这样的 newOrder 响应当作确定失败。
  - 自动续期对保存下来的 newOrder 408 与 429 同样处理：等待 CA 的 Retry-After,不再作为结果未知而阻塞。

  库 API 变更：删除 `transport::TransportError::SubmissionIntent`;新增 `account::AccountError::Interrupted`(换钥请求发送前被取消)。

- **吊销改为显式状态机（#83）** — 保存的吊销状态是 `aster_acme_core::revocation::Revocation<B>`(`NotRequested`、`Pending`、`Confirmed`);待定或已确认的吊销一定带有目标、CA、签名方、原因和请求时间。所有迁移都在纯函数 `aster_acme_core::revocation::next` 里，`RevocationService::revoke` 只执行它返回的效果。`operation.toml` 的 `revocation` 表形状不变，v0.1.0-alpha.4 写出的 journal 可直接读取(只有 alpha.2/.3 才会写出的形状不再支持)。`cert` 命令 JSON 输出里的 `revocation` 只列出当前 `state` 适用的字段(`not_requested` 不再带值为 `null` 的 `reason`、`requested_at` 和 `confirmed_at`)。库 API 变更:`revocation::RevocationRecord` 改为 `Revocation<RevocationBinding>`,通过 `state()`、`binding()`、`requested_at()`、`confirmed_at()` 读取；`RevocationRecord::check_request`/`check_target` 改为 `RevocationTarget::check_request`/`check_saved`;`revocation_action` 的参数由 `bool` 改为 `ReasonMatch`;`IssueError::{RevocationInput, RevocationInterrupted, RevocationUncertain}` 由 `IssueError::Revocation(RevocationError)` 取代，每种情况一个变体。

- **已保存的 `dns_external` 记录不再按 DNS provider 记录处理（#78）** — `dns_external` solver ID 只由 0.1.0-alpha.1 写出。带此 ID 的记录现在与其他非 provider solver 一样处理：其上待清理的 DNS 发布不再让 `cert remove` 拒绝并提示一条 `provider cleanup` 根本处理不了的命令，也不再算作阻止 `provider remove` 的引用。这类记录发布过的 TXT 值仍留在 DNS 服务商处，需要手动删除。`dns_provider` 记录行为不变。库 API 破坏性变更：删除 `aster_acme_cli_storage::issuance::ProviderSolverId::LegacyExternal`，`ProviderSolverId::from_saved_id("dns_external")` 返回 `Other`。

- **Profile TTL 为 0 现在表示使用 DNS 服务的默认 TTL（#77）** — DNS provider Profile 的 `ttl_seconds = 0` 不指定 TTL：DNS 服务有文档化默认值时 provider 省略该字段；没有时发送该服务所有套餐都接受的文档值。ADPP 请求省略 `ttl_seconds` 字段。此前宿主会发送 0 并在运行 provider 前将其拒绝，每次 present 都失败，订单无法推进。内置 provider 对 0 的处理如下；非 0 值行为不变：

  | DNS 服务 | 之前 | 现在 |
  | --- | --- | --- |
  | Cloudflare | 0 → 60 | 省略 `ttl`，由 Cloudflare 自动 TTL（DNS-only 记录为 300 秒） |
  | 阿里云 DNS | 0 → zone `MinTtl` | 省略 `TTL`，阿里云默认值（600 秒） |
  | DNSPod | 0 → 600 | 0 → 600（所有套餐可用） |
  | 华为云 | 0 → 300 | 省略 `ttl`，华为云默认值（300 秒） |

  Profile 与签发 journal 仍保存整数 TTL；旧版本以 0 冻结的发布计划恢复时使用 DNS 服务的默认值。计划 TTL 为 `null` 的 journal（没有任何发布版本写出过）会被拒绝，错误信息指出 `certs/<name>/<generation>/operation.toml` 中的 `authorizations_json[].publication_plan.ttl_seconds`。`provider show` 显示 `0 (DNS service default)`，JSON 输出仍为 `0`。库 API 破坏性变更：`aster_acme_dns::DnsRecord::ttl_seconds` 由 `Option<u32>` 改为新类型 `aster_acme_dns::RequestedTtl`（`ServiceDefault` 或 `Seconds(NonZeroU32)`，序列化为整数，0 即 `ServiceDefault`）；`aster_acme_cli_storage::provider::ProviderProfile::ttl_seconds` 由 `u32` 改为 `RequestedTtl`。

### Removed

- **删除没有调用方的公开库项（#90）** — 删除没有生产代码使用的公开项。对嵌入者是库 API 破坏性变更：
  - `aster_acme_dns_builtin::rrset`（`ConditionalRrsetFactory`、`RrsetProtocol`、`RrsetSnapshot`、`ConditionalWrite`）。`aster_acme_dns::backend::MutationModel::ConditionalRrsets` 保留至 #96 删除。
  - `aster_acme_core::workflow::{PreparationState, CleanupState}` 与 `IssuancePhase::PreparingAccount`。已发布版本从未写出 `preparing_account`，已有 journal 不受影响。
  - `aster_acme::challenge::{ChallengePolicy, ChallengePreferences}` 及 `ChallengeError::{InvalidPreferences, NoCompatibleChallenge}`。
  - `aster_acme::storage::query::IssueQuery::phase` 与 `AccountQuery::{name, state}`。`AccountQuery::matches` 改为只接收记录，`AccountQuery::matches_fields` 只接收 directory 与可用性。
  - `aster_acme_validation::dns01`（`DnsVisibility`）与 `dns01` feature。TXT 观察仍由 `precheck-dns` 提供。
  - `aster_acme_dns::backend::ConfigFieldKind::{Boolean, Integer, Json}`。内置字段全部是 `Text`。

  CLI 行为与落盘格式不变。

### Fixed

- **CA 重试期限** — ARI 发现失败或建议不可用时，取六小时重查计划与限幅后的 CA 期限中较晚者。服务器错误带有效 `Retry-After` 时不立即重试。ARI 在保存意图和每次重试等待后、发出 GET 前复核证书是否已过期。首次 GET 前过期时保留原查询历史。Rust 调用方匹配 core 刷新枚举时须处理 `Event::Expired`、`Effect::RestoreUnsent` 和 `Effect::SkipExpired`。轮询提示为零或已过期时，100 毫秒防忙循环延迟记为本地等待，不阻塞续期。续期前任退避写入中断后，新订单仍遵守已过期子申请保存的 CA 期限。

- **延后的证书签发（#121）** — `finalize` 收到 HTTP 408 或 429 后遵守 `Retry-After`，重新查询同一订单，仅在 CA 返回 `ready` 时再次提交原 CSR。仍受总期限与轮询上限约束。延期后不能仅凭本地过期执行 `cert remove --failed` 或清理验证材料。网络超时、响应丢失和 5xx 不授权重放。
- **替换 nonce 时保留订单拒绝证据（#122）** — CA 以 `badNonce` 拒绝 `newOrder` 且本地未能准备好替换请求时，日志保存原拒绝和等待下限。续期可在退避后重新规划，`cert remove --failed` 可清理失败申请。已保存的未知结果不追溯改判。

- **单张不可读证书不再让整个维护周期失败（#126）** — ARI 刷新、自动续期和部署重试改为逐份读取证书，只跳过保存状态读不出的证书（例如损坏的 `cert.toml` 或 `in_use` journal）。ARI 以 `unreadable` 报告其名称和类型化存储错误（不写 `operation_id`）；续期与部署报告把它显示为带诊断和提示的失败项，其他证书仍完成该阶段。需要该证书租约的命令仍报告自身错误。库 API 破坏性变更：`IssueStore` 新增 `certificate_names`；`maintenance::Entry::operation_id` 改为 `Option<String>`；`maintenance::Outcome` 新增 `Unreadable { stage, error }`；`AutomaticTasks::renew`/`deploy` 接收不可读列表及新的 `maintenance::StageKind`、`maintenance::Unreadable`。
- **`cert remove --all` 中断后可重跑完成，所有范围清理原子写入临时文件（#129）** — `.removing` 标记改为记录范围的私有文件；未完成的 `--all` 标记可在重跑同一条命令时继续，空目录标记（alpha.4）、其他范围的标记以及其他命令看到 `--all` 标记时仍一律拒绝。`cert.toml` 改到版本文件与目录之后最后删除，续跑不要求 `cert.toml` 存在或 `in_use` 指向现存版本。仅缺少配置不能授权删除剩余世代，确认期间标记丢失或范围改变时停止恢复。Operation、Revoked、Failed、All 和 History 也都会清理原子写入中断留下的临时文件（`.<托管文件名>.<22/36 位随机值>.tmp`），并保留名称相似的用户文件。未完成 `--all` 的提示会要求重跑同一命令。库 API 破坏性变更：`CertStoreError::RemovalIncomplete` 新增 `marker: RemovalMarker` 字段。
- **standalone 验证取消测试不再与 50 ms 期限竞态（#127）** — CLI 测试对取消路径使用无期限预算；期限路径只在空闲客户端连接后暂停 Tokio 时钟再推过期限，两条路径都不依赖宿主机调度。
- **终端里的验证选项冲突报同样的错误（#128）** — 在交互终端运行 `cert issue -c dns_provider` 并带 `--webroot` 时，原来提示 `dns_provider requires its provider profile configuration`，现在与非交互一致，提示 `DNS provider validation does not use --webroot or --listen-address.`，并且在任何提问之前就拒绝；其他方法带 `--provider` 或 `--dns-target` 也是如此。
- **Provider registry 锁争用不再推进续期退避（#76）** — 另一个进程（例如 `provider add/edit/remove`）在锁超时内一直持有 DNS provider registry 时，`cert renew` 与 daemon 改为报告 `provider registry execution lock is unavailable: lock wait timed out` 并给出锁争用提示，已保存的失败次数和重试时间保持不变，与其他租约争用的既有承诺一致。registry 锁路径不安全时仍是计入退避的存储错误，报告改为 `certificate storage failed: <原因>` 加存储提示，不再与超时合并为 `provider registry is busy or unsafe`（或裸露的 `provider registry is busy`）。所有租约的锁等待消息结尾统一为 `: lock wait timed out`，不再附带内部锁错误文本。库 API 破坏性变更：`IssueError::LeaseUnavailable(&'static str, String)` 改为 `IssueError::LeaseUnavailable(LeaseKind)`，`LeaseKind { Account, Certificate, Daemon, ProviderRegistry }`；`ProviderProfileStore::lease` 返回 `Result<ProviderLease, IssueError>`。
- **验证发布错误与修复提示类型化（#75）** — standalone 或 TLS-ALPN 监听器停止、绑定失败或无法读取地址时，报告 `validation publication failed: <HTTP-01 standalone|TLS-ALPN-01> listener on <地址> <原因>`，提示给出该地址、端口和公网 80/443 端口，不再像 `HTTP challenge listener stopped unexpectedly` 那样拿到 webroot 提示。webroot 失败报告 `validation publication failed: webroot challenge file failed: <路径>: <原因>`，始终点名出错的文件或目录并给出 webroot 提示，包括此前拿到通用提示的权限错误。DNS provider profile 无法加载时消息不变，提示改为点名该 profile。手动验证确认与证书链选择的终端提示失败不再算作发布失败，分别报告 `validation confirmation prompt failed: <原因>` 与 `certificate chain selection prompt failed: <原因>`，提示先用 `cert show` 查看已保存的验证要求再用 `--yes` 恢复，或用 `--chain`/`--default-chain` 恢复。删除通用的 "Check the selected validation implementation…" 提示；CLI 按错误类型而不是消息文本选择提示，JSON `error.hint` 同样变化。库 API 破坏性变更：`IssueError::Publication(String)` 改为 `IssueError::Publication(PublicationError)`，`PublicationError { Listener { kind: ListenerKind, address, failure: ListenerFailure }, Webroot { detail }, Provider { profile, detail } }`，`ListenerFailure { Bind, Address, Stopped }`；新增 `IssueError::Interaction { purpose: InteractionPurpose, detail }`（`ValidationConfirmation`、`ChainSelection`），用于报告 challenge solver 与 chain selector 中的提示失败。

## [0.1.0-alpha.4] - 2026-11-29

### Added

- **候选证书链（#13）** — 从证书下载响应的 `Link; rel="alternate"` 发现并验证同叶子备用链。`cert issue --chain CHAIN` 仅选择本次签发链，`--preferred-chain CHAIN` 选择并保存链名作为后续续期的软偏好，`--default-chain` 跟随 CA 当次默认且不改变已保存偏好。交互把预选的“跟随 CA 默认”策略与全部具体链分开展示，当前默认链也可单独选择并以默认否确认是否保存为软偏好；只有一条链时同样可选。未来名称缺失或歧义时告警并回退 CA 默认；一次性链不可用或歧义时保留已签发 operation 供恢复，不重新下单。每个世代记录实际发布链身份及回退默认链的原因，最终 JSON 结果同步携带；alternate URL 不落盘。选链提示空闲时仍响应取消/期限；恢复校验已提交产物完整性，不把证书过期视为损坏。

- **PKCS#12 部署（#55）** — `cert deploy add/update --p12-path` 发布证书链与私钥 bundle，沿用密钥权限与完整准备后发布管线。绑定只存互斥的 env/密码文件引用；daemon 推荐 0600 密码文件，只有交互式显式 run 可使用不落盘的密码。无来源的自动执行失败、不自动重试，JSON 不包含密码值，目录仍保持 PEM 四件套。

- **库嵌入签发适配器（#48）** — `aster_acme` 示例使用库内自带的账户与签发适配器，并增加针对内存存储边界的测试。
- **注册后修改未来条款授权** — `account update --auto-accept-new-terms` 接受 CA 当前条款并持久化自动接受未来条款 URL 更新；`--clear-auto-accept-new-terms` 在本地撤销授权并保留已接受 URL。开启前读取在线 directory，无法确认当前条款时失败关闭（CA 未公布条款时仍保存授权并在报告中明确说明）；撤销不发送任何请求。两者都不向 CA 发送账户更新，`--yes`/JSON 不会隐含同意。`account show` 继续展示授权状态与精确已接受 URL。

### Changed

- **`account update` 组合 scope 报告（#58）** — `account update` 逐 scope 报告结果：CA 已提交的联系人证据与 profile、条款变更保留在同一次结果里，本地保存失败时错误列明已生效的 scope；联系人失败区分未提交、明确拒绝、远端结果未知，以及 CA 已接受但本地保存未确认（嵌入者使用 `ContactUpdateError`）。条款授权可与联系人/profile 同次组合；全部 directory 校验（profile 广告、当前条款值）仍先于第一个 mutation，CA 不一致时整个调用零副作用。update 的 JSON 输出形状随之调整：单个 `{name, contacts, profile, terms}` 对象按已应用 scope 分段，替代原先的扁平单 scope 对象。`--auto-accept-new-terms` 与 `--clear-auto-accept-new-terms` 彼此仍互斥，只有显式条款 flag 与 `--yes` 同时给出才跳过独立条款确认。交互组合调用逐 scope 确认，文本 `account show` 显示已保存默认 profile 或未设置状态；badNonce 拒绝后重签准备失败保留拒绝与失败原因。组合撤销仍保留原已接受 URL，清除 profile 与撤销授权可纯离线完成；profile 菜单复用预检广告，并发条款同意冲突时停止覆盖，持久化失败明确报告保存结果未确认；拒绝或取消确认退出 130，并保留此前已生效 scope 的说明。

- **AsterForge 依赖** — 升级共享的 HTTP、进程、panic hook 和工具库。panic hook 的默认时间戳改用 `time`，AsterACME 的依赖树移除了 `chrono`。macOS 并发创建锁文件遇到瞬态 `ENOENT` 时，改由 `aster_forge_utils` 重试一次。

## [0.1.0-alpha.3] - 2026-11-20

### Added

- **双语文档站点** — 发布中英文双语 Starlight 文档站点 [acme.docs.astercosm.com](https://acme.docs.astercosm.com/)，覆盖安装、快速开始、账户、challenge 方法、签发与续期、部署、DNS provider、守护进程和 CLI 参考，由 CI 链接检查并自动部署；开发者契约文档迁移至 `developer-docs/`。新增 `CODE_OF_CONDUCT.md`、`CONTRIBUTING.md` 与 `SECURITY.md`。

- **容器镜像 shim 与构建元数据** — Release 镜像以 tag commit 作为 CLI 构建修订号，六个顶层子命令（`account`、`cert`、`daemon`、`provider`、`version`、`help`）可在 `docker exec` 下直接执行，不再需要 entrypoint 前缀。附带挂载 `data/` 与 `ssl/` 卷的 compose 示例，Dockerfile、entrypoint 和 compose 文件迁移至 `docker/`。

- **RFC 8738 IP 标识符证书** — 以 HTTP-01 和 TLS-ALPN-01 为 IPv4/IPv6 地址签发证书：类型化 `Identifier` 贯穿订单、授权、CSR（DNS/IP 混合 SAN）、返回证书校验、恢复、续期与吊销。`-d/--domain` 仅收 DNS 名，新增可重复的 `--ip ADDRESS` 收 IP 字面量（首个 `-d`，否则首个 `--ip` 为主标识符；交互提示同时接受两种）。DNS-01/DNS-PERSIST-01 在任何副作用之前拒绝 IP 标识符且零 ack。TLS-ALPN-01 按 RFC 8738 反向名 SNI 路由 iPAddress SAN 证书；HTTP-01 材料使用 IPv6 括号 Host 形式并跳过 DNS 解析；CAA 预检将 IP 标识符报告为不适用（RFC 8659 只覆盖 DNS 名）。IP 主标识符的默认证书名加 `ip-` 前缀（冒号替换为连字符，如 `ip-2001-db8--1`）。签发报告与 JSON 改用 "Identifiers"。真实 CA 的 IP 签发验收与 loopback 证据分开记录。

- **ACME 证书 profile（draft-ietf-acme-profiles）** — 从 directory metadata 发现 CA 广告的 profiles，`cert issue --profile` 按单选择（newOrder 前按广告校验；未广告名称直接失败并列出可用项，零副作用），选择作为证书身份的一部分在恢复/续期中固定——元数据漂移不会隐式替换。账户支持默认 profile：`account register --profile`、`account update --profile/--clear-profile`（对照在线 directory 建议性校验）以及 `account show --profiles`；`cert issue --profile` 优先于账户默认，已保存证书不隐式迁移。订单对象回显 CA 选择，与请求不一致按身份变化拒绝。终端上的交互式 `cert issue` 列出广告 profiles 并预选账户默认（Esc 取消）。规范：draft-ietf-acme-profiles（https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles）。
- **华为云 DNS** — CLI 默认构建包含该后端，嵌入式宿主使用 `huawei_cloud` 显式启用。`project_id` 可省略并按所选 region 通过 IAM 自动发现；`region` 可省略，默认 `cn-north-4`。公网 zone 发现、HWS 签名和持久 RRset 恢复采用尽力所有权：读取与 PUT/DELETE 之间的外部并发修改可能被覆盖或误删，不保证原子隔离（#41）。

- **阿里云云解析 DNS 与腾讯云 DNSPod** — CLI 默认包含这两个后端，精简构建可分别选择 `dns-aliyun` 和 `dns-tencent-cloud`。四家内置 provider 共用备注契约但允许 provider 覆盖格式；默认使用 `asteracme-<publication_id>`，阿里云因 50 字符上限使用 `acme-<publication_id>`。阿里云在创建成功后通过 `UpdateDomainRecordRemark` 写入，并在备注失败时只重试备注阶段，不重复创建 TXT。两者发现并保存最终发布目标的 zone，在回执中记录实际 TXT TTL，并在清理前核验记录。DNSPod 用发布备注对账丢失的创建响应。阿里云显式请求域名详细属性以发现最小 TTL，识别文档定义的记录状态，须保存创建响应中的 `RecordId`，并拒绝借用已有同值记录。（#40、#39）

- **库嵌入签发示例** — `cargo run -p aster_acme --example embedded_issuance` 走完完整嵌入路径：CA 发现、经 `AccountService` 注册或复用账户、嵌入方实现的 HTTP-01 webroot `ChallengeSolver`、按 `IssueStore` 契约恢复已保存请求，以及产物提升。示例默认指向 Let's Encrypt staging 并使用临时 data-dir，随 workspace CI 编译；双语 README 快速开始将其作为 library-first 入口链接（#33）。
- **DNS 发布 TTL** — 通过 `provider add/update --ttl-seconds` 配置 TXT 请求 TTL（默认 120，RFC 2181 范围 0–2147483647），恢复和 Profile 修改不改变已有发布计划中的 TTL。厂商限制仍归各 backend，本地传播观察保留现有建议性行为。
- **自动接受 CA 条款更新** — `account register --auto-accept-new-terms` 同意当前 directory 条款，并持久化授权未来条款 URL 更新，供无人值守账户 ensure 和续期使用。`account show` 展示精确已接受 URL 及授权状态；`--yes`、JSON 模式和隐式 ensure 不会开启授权。

### Changed

- **破坏性变更：默认 data-dir 统一为反向域名路径** — 修复 Linux 默认目录回落为 `~/.config/acme` 的缺陷：三平台统一使用 `com.astercosm.acme`（macOS `~/Library/Application Support/com.astercosm.acme`，Linux `~/.config/com.astercosm.acme`，Windows `%APPDATA%\com.astercosm.acme\config`）。不做自动迁移；Linux 默认路径从 `~/.config/acme` 变为 `~/.config/com.astercosm.acme`，迁移步骤（含目标已存在、`XDG_CONFIG_HOME` 与非空目录的处理）见[数据目录文档](docs/src/content/docs/admin/data-dir.mdx)。macOS 路径不变。

- **账户子命令重构（8 个）** — `switch`→`default`，`update-contact` 与 `set-profile` 合并为 `update`（联系人 + 默认 profile 一处），`profiles` 并入 `show --profiles`，`deactivate` 并入 `remove --deactivate`（先 CA 停用、后本地删除）。终端上无参数的 `account update` 打开 scope 菜单，用方向键在 CA 广告 profiles 中选择。

- **ACME wire 与检查契约** — 账户、标识符、订单、授权、directory metadata 和 ARI 资源保留未知扩展成员，同时保留 `keyChange`、`newOrder`、`revokeCert` 等 directory 能力 URL 的可选语义。日志使用 JSON 快照保留订单与授权扩展中的 null 值。`IssueService::inspect` 改为接收调用方的取消/截止时间上下文，签发结果区分调用方取消与操作预算耗尽，包括 provider 和宿主进程超时。

- **DNS Provider 错误诊断** — 内置后端失败时尽可能显示 API action、HTTP 状态、通过校验的厂商错误码及安全 request ID；原始响应正文和厂商 message 仍不输出，外部后端的安全 provider code 也由同一 CLI 路径展示。

- **DNS 读回对账** — 内置 provider 共用有界只读重试预算，保留厂商各自的可见性及所有权检查；不重放不确定创建，不把响应格式错误或身份冲突视为可见性延迟。

- **DNS HTTP 动作** — `HttpRequest.method` 改用公共 `HttpMethod` 枚举，可选操作名由 provider 提供给宿主诊断。内置厂商模块移至 `provider::vendors`，共享实现置于内部 `provider::common`。供应商 Cargo feature 自动启用所需共享实现能力，HTTP 动词枚举成员不再依赖供应商开关。

- **部署核验** — reload 前对整组发布文件核验暂存内容、身份和适用权限；失败报告已完成替换的路径，继续保留部分文件集和整组重试契约，不承诺整组原子性或自动回滚。已有目的路径无法规范化、不能证明所有权无冲突时，拒绝配置及部署；恢复访问或移除失效绑定后再重试。
- **可选验证依赖** — `aster_acme_validation` 空 feature 不再引入生产 Tokio 依赖，独立检查并测试可选 feature 组合。

- **签发与发布核验** — 增加 loopback HTTP 的 finalize、证书下载和 storage completion 闭环测试，并直接覆盖发布回执身份、重复 ID、控制字符和批次原子性边界。

### Fixed

- **已保存请求选择** — issue 恢复、show、remove 和 revoke 接受以 `-` 开头的合法 operation ID，不再误作命令行选项。
- **ACME mutation 恢复** — 408/429 保留吊销 Pending、challenge/finalize Submitted 证据，不作为明确拒绝；保留 ack/finalize 等待下限、已有不确定吊销状态和显式重试边界。
- **维护诊断** — 单证书 refresh 失败后持久状态读回也失败时，同时保留两个错误，将最新调度时间标为不可用，并继续处理其余证书。
- **Release 符号归档** — Windows 符号归档保留链接器输出的 crate 词干 PDB 名（`aster_acme.pdb`），使调试器与可执行文件中记录的 basename 匹配；macOS 归档改用 `lldb` 反推 v0 mangled 回溯，替代无法解析 Rust 符号的 `atos`。

## [0.1.0-alpha.2] - 2026-11-18

### Added

- **发布流水线** — 版本 tag 自动发布：带变更日志摘录的 draft GitHub release，linux amd64+arm64（musl 静态）、macos amd64+arm64 与 windows amd64+arm64 的 `aster-acme` 二进制，各自附按版本归档的符号文件（macOS `dwarfdump` UUID 配对、Linux GNU build-id 调试文件、Windows PDB sidecar），支持离线 backtrace 反推（#9）；GHCR 与 Docker Hub 的 Alpine 多架构签名镜像，`latest` 仅跟随正式版 tag；每个 release 同步更新 Homebrew tap formula。附带 cargo-binstall 元数据按 target 映射 release 资产。

- **内置 DNS 后端** — 通过同一校验注册表发现后端配置与工厂。新增按厂商 feature 选择的 Cloudflare（嵌入式 `cloudflare`，CLI `dns-cloudflare`），可选固定 zone 或按 CNAME 最终目标自动发现并持久化 zone 身份、publication comment 对账、私有 token 文件与精确所有权清理。Provider 产生版本化 HTTP/checkpoint 动作，由宿主通过有界 Forge 传输和持久化 publication/RRset 租约执行。提供条件 RRset 状态机，保留无关值与字段，只对明确版本冲突重新合并，不确定所有权时保留记录；真实 DNS/公网 CA 验收另计。

### Changed

- **DNS 配置** — 内置与 ADPP 共用 `dns_provider`，新增 `provider backends` 和私有 `--settings-file` 输入，Profile 列表展示后端 ID，交互验证菜单优先列出 `dns_provider`，并支持按申请域名显式指定 DNS 发布目标。Profile 要求 `backend_id` 与 `backend_config_version`，证书定义固定后端/配置版本及非秘密远端 binding。旧 `dns_external` 定义与旧 Profile 布局保留但不自动读取或迁移；ADPP v1 请求仅传最终记录名，不再传 CNAME 路由字段；外部 provider 需适配此预发布协议变更。

- **CI 触发范围** — 仅在 `main` 的 push 和目标为 `main` 的 PR 上运行检查，同一 PR 或分支的新运行取消旧运行，避免功能分支重复执行 push/PR 两套检查。

- **Forge 进程执行** — 使用已发布的 `aster_forge_process = 0.1.0-alpha.3` 替换退役的 `aster_acme_process`，承载有界子进程生命周期机制；ADPP 与部署仍各自拥有协议和副作用策略。进程树清理未完成时覆盖直接 child 的成功结果，保留副作用不确定状态并禁止自动重放。

## [0.1.0-alpha.1] - 2026-11-16

首次预发布。Rust API 与本地格式仍可能直接变化，不提供旧格式兼容读取或自动迁移。

### Added

- **Cloudflare ADPP 示例 Provider** — 新增`examples/dns-providers/cloudflare_adpp.py`：仅用标准库的 Python 3.9 外部 provider，实现 ADPP v1 `present`/`cleanup` 对接 Cloudflare。按最长后缀发现 zone（可用`zone_id`固定）；record `comment`记录`publication_id`实现幂等重发布；同值预存记录标为`preexisting`且永不删除；清理按 record ID 与精确值核对后才删除，不一致时失败关闭保留记录；错误映射`authentication_failed`/`authorization_denied`/`rate_limited`/`provider_unavailable`。凭据经`provider_custom`传入（`api_token`或`token_file`，可选`zone_id`与仅测试用的`api_base`）；本地 mock 测试不联网，已接入 CI。

- **外部 DNS Provider（ADPP）** — `provider add/list/show/update/remove`管理私有独立Profile，`-c dns_external --provider NAME`支持签发与续期，`provider cleanup NAME`重试终态清理。默认允许全部合法发布域，可用`--allow-zone`增强限制并用`--clear-zones`清除；变更前固定CNAME路由，CA ack前保存逐记录回执与限流下限；保留预存TXT、部分成功和未知结果。custom值全量敏感，仅经stdin传递并从报告隐藏；子进程不继承环境。部署reload与ADPP共用独立进程crate的进程树/有界IO机制。内置厂商客户端和真实DNS/staging验收另计。

- **DNS Persist（实验性）**：通过 `-c dns_persist` 支持 `draft-ietf-acme-dns-persist-02`，校验issuer元数据，按无序集合比较`issuerDomainNames`，以签名POST-as-GET证明账户控制权，派生绑定域名/账户密钥/账户URL的SHA-256哈希TXT，支持通配符范围与多字符串展示。首次人工发布，验证后长期保留；重启、续期、账户换钥及无人值守维护只复用确认过且未改变的记录，新值仍需人工发布。旧草案拼写仅保留不执行；DNS provider自动写入和公网CA验收仍独立。

- **账户管理**：具名 CA 账户的注册、按密钥找回、联系人更新、换钥、停用及本地删除。支持 Let's Encrypt、ZeroSSL、Google、自定义 directory、明确条款同意、EAB，以及账户／证书独立密钥选择。
- **证书签发**：单域名、SAN、通配符申请，支持人工 DNS-01、人工／webroot／standalone HTTP-01 与 standalone TLS-ALPN-01。持久化固定密钥、CSR、挑战材料和 CA 提交证据，恢复时不静默另建订单。
- **签发 journal 格式**：NewOrder意图字段改为 `new_order_intent_saved`，授权中的发布材料改为 `validation_requirement`，叶子证书到期时间从续期计划读取并移除重复字段。预发布格式继续使用journal version 1，不读取或迁移旧字段布局。
- **续期与吊销**：前台单次／批量续期、保存定义复用、ARI 窗口随机选时与 Retry-After，以及按有效期随机提前的回退计划（不足十天按一半，其余按三分之二）。查询失败保留计划，支持过期前任续期，过期后停止 ARI 查询；吊销显式选择`--sign-with account|certificate-key`，证书密钥模式无需原账户，账户模式无需证书私钥或CSR；过期证书仍可交由CA决定。发送边界保存精确DER指纹、CA、原因和实际签名身份，区分明确未发送与结果未知，保留本地文件。吊销使用独立session契约；公共签名API正名为`JwsSigner`和`SoftwareSigningKey`，无旧名转发兼容层。
- **周期证书维护**：`daemon run-once`执行一次周期；`daemon run`以前台常驻方式按可配置间隔（默认60秒）循环。每个data-dir使用独占跨进程租约，人类输出使用带时间戳的级别日志，JSON逐行输出事件；周期串行不重叠，Ctrl-C/SIGTERM协作退出并保留已启动工作的结果。两种模式均刷新到期ARI建议、续期符合准入条件的`webroot`、`standalone`、`tls_alpn`、`dns_external`及已配置`dns_persist`证书，并重试已配置部署。续期失败按1分钟、10分钟、100分钟、之后每天退避，遵守CA `Retry-After`且保留旧`in_use`证书；newOrder结果不确定时阻止自动新建订单。部署失败独立保存重试期限，到期后只重试已知发布／reload失败，不重新续期；执行租约内重新核验绑定快照、generation和期限，reload结果不确定时禁止自动重放。续期准备失败与操作期限耗尽纳入退避，用户取消和锁竞争不增加失败次数；旧快照不能覆盖新重试状态。管理员可通过`cert renew --now`或`--all --now`提前重试本地退避；人工验证明确跳过，cron仍可调用run-once。
- **部署**：每张证书可绑定多个标准 PEM 目录或独立产物路径，支持 Unix 文件／私钥权限、签发／续期后自动部署及离线 list/show/update/remove。全部选定文件暂存并同步后逐一替换，Unix 在打开的父目录句柄下完成发布与清理，全部发布成功才 reload。自动发布前单独持久化待部署 generation 意图，取消或重启后 daemon 可继续，且不会把旧 generation 误标为已部署。手动／自动取消均等待已启动发布，部署前校验证书与私钥身份；reload 结果未知时跨配置和版本保留状态且不重放，副作用开始前取消时完整还原原代次及重试检查点，取消后仍保留部署报告。执行次数、期限、进程清理及 stdout/stderr 收集均有界；单目标失败继续其他目标，保留已签发证书。
- **命令行**：签发及 `provider show/cleanup/remove` 支持交互选择 Profile，终端中的 `provider add` 补齐缺失输入，`update` 未带变更参数时通过草稿菜单编辑 executable、argv 和 zone，子菜单返回保留草稿，保存时复核完整快照，取消不写入，显式参数仍直接执行；Provider list 复用带颜色的表格，show 展示 TOML 路径；JSON/非终端要求明确输入。`cert remove NAME --failed`清理明确失败且不可恢复的未签发申请，保留已签发、可恢复和结果未知的记录。交互式输入、按命令限定参数、离线库存、缺钥时的账户元数据查看、显式 CA 核验、统一 UTC 进度与表格、JSON 报告、构建信息和安全 debug 阶段日志。人工验证待办的文本与 JSON 恢复命令均携带精确 operation ID。独立配置请求超时、操作期限、轮询间隔与轮数上限，展示轮询计数及 Retry-After 来源。状态根依次由 `--data-dir`、`ASTER_ACME_DATA_DIR` 或平台默认目录确定。
- **CAA 预检**：issue/renew 在新订单前按 CA 广告身份、父域 CAA、通配符及账户／验证方式约束给出建议。不匹配、未知扩展、DNS 失败和超时不阻断 CA 验证。CAA／TXT／HTTP 以feature按需启用，由可嵌入Runner显式执行，共用默认5秒阶段预算与取消策略，结构化报告保留部分观察，并在CAA/TXT诊断中保留系统解析器初始化阶段和底层原因，区分CA身份缺失与本地初始化失败。不修改系统DNS或Hickory，不增加回退解析器。库默认关闭预检，CLI默认启用。
- **协议诊断**：类型化 ACME 资源与 IANA 全部 32 种错误类型，附 RFC／草案出处；保留未知扩展、标识符子问题、ARI explanationURL 精确映射、跨到期时刻窗口截断及拒绝／不确定证据，每周在线核对 IANA 注册表。
- **嵌入与文档**：对象安全的 signer/store/solver/observer 契约、按方法划分的具名材料模块、集中方法准入与发布策略、类型化长期验证快照，项目及 CLI 契约、任务路由、模块设计、RFC 索引，以及分开的本地／staging 验证记录。
- **仓库治理自动化**：采用组织共享、固定 SHA 的 `AsterCommunity/aster-automation` Action 与仓库自有的 `.github/aster-automation.json`：按变更文件确定性维护路径标签（`Rust`、`Python`、`Documentation`、`Dependencies`、`Scope: Core|Protocol|Client|Crypto|Challenges|Storage|CLI|Deployment`、`Risk: High`覆盖`crypto.rs`、`transport.rs`、`storage.rs`入口及对应目录），维护关联 Issue 生命周期（`Priority:*`、`Status:*`、`Wait For PR`、`Merged`），聚合 `PR Gate` 与 CI 生命周期标签并原地更新诊断评论，为默认分支及定时任务失败维护带 fingerprint 的故障 Issue（含 flaky 与基础设施分类），每小时 reconcile 并同步标签定义，issue 模板预置新报告标签，维护 release readiness dashboard。多个全量写入标签的 workflow 共享 FIFO 队列；同 SHA 的不同CI workflow run分别处理。`Repository Automation`校验配置、路径规则和并发契约。

### Changed

- **DNS 清理与传播**：保存 Provider 回执后等 5 秒，对每个 TXT owner 做一次本地建议性检查（默认预算 5 秒），同名的全部预期值须在同一应答中匹配；匹配立即请求 CA，缺值、解析错误或检查超时额外等 10 秒后交给 CA。显示 DNS 清理进度，清理失败不将已签发证书判为失败。Profile 传播配置现在分别控制检查前等待和单次检查预算，显式旧值保留。外部 Provider 清理保留逐条成功结果；receipt 恢复后仍遵守持久化重试下限。仅在 CA 结果已确定终结，或已过期且从未提交 finalize 的 pending/ready 订单下清理；确定性 CSR 拒绝也可清理。finalize 结果未知时继续禁止 DNS 清理和 journal 删除。
- **恢复与并发**：账户写入显式携带共享租约到阻塞任务结束，signer阶段和执行阶段的账户锁竞争采用相同分类，不增加续期失败退避；换钥 IO 串行，提交任务保留租约并完成取消后的结果分类，确认绑定已检查身份；Confirmed 换钥恢复统一由账户服务本地提交。账户换钥保留旧挑战材料，证书视图按持久化 catalog 恢复，拒绝过时提升。稳定账户 ID 由库生成，provider profile zone 与 DNS routing 共用 owner 语法。可选下单前预检受取消信号和操作期限约束。保留finalize结果未确认的过期请求，创建与finalize拒绝的较晚Retry-After同步保留到前任的重试报告，创建新续期世代前仍须遵守该下限。前台续期准入、历史子请求提交屏障、pending-generation部署准入、检查点转换和重试期限统一归库策略，保留时间精度；storage在租约内比较完整绑定后条件写入，续期准入拒绝与文件故障分开诊断。ARI、到期续期和部署重试由库级维护协调器按阶段运行；文件租约留在storage，reload执行留在宿主。CA发现与自动部署共用取消／期限；两次reload之间取消仍保存已知失败的重试退避；批次保留已提交结果。
- **发布与清理**：部署直接使用普通文件和稳定目录路径，不使用链接、目录交换或承诺整组原子事务。Webroot 固定目录身份，Windows 使用参与重命名共享检查的目录访问权，新目录权限同步后发布；shutdown 回收阻塞 worker；HTTP 建议性预检复用连接池，遵循用户代理并允许内网目标，DNS/HTTP共用专用预检时限，固定最多5秒，并接受HTTP-01响应末尾ASCII空白。Webroot 核验实际隔离的对象后再清理，保留用户替换文件。人工验证确认支持可见输入/编辑与默认否；独立读取线程在终端空闲时仍轮询取消、shutdown与操作期限，自行恢复终端模式后回收；诊断写入或 flush 失败不会报告成功。
- **存储与跨平台**：版本化 TOML、有界类型化查询、标准库锁及平台文件校验。Unix 使用私有权限和内部 in_use 相对链接；Windows 使用继承权限及可恢复完整目录副本。Unix 新建目录项在远端操作前同步，metadata 保存不能重建已删除账户。Windows 进程重启恢复不等同掉电后 rename 目录项持久性；无关用户文件保留。
- **运行时与依赖**：复用惰性 HTTP 连接池，隔离账户策略与 nonce；依赖版本／features 归根 workspace，限定 rustls/AWS-LC。优化 release 体积，仅可执行入口安装 Forge panic hook，私有报告脱敏且不重放 mutation。
- **构建与 CI**：新解析的 registry 版本须满足七天发布冷却期，已有 lockfile 版本继续可用。覆盖 Linux、macOS、Windows，检查导入归属、依赖 features、本地文档链接及独立预检feature组合，并验证库关闭预检时不引入DNS解析器；CLI的external DNS使用独立resolver。源码、清单和 Cargo 输出显式按 UTF-8 解码，不依赖 Windows 默认编码。构建信息不借用无关父仓库 revision，也不监视不存在的压缩分支引用；dirty 只包含已跟踪变更。Linux CI 追加覆盖率任务，收集 `cargo-llvm-cov` 的 LCOV 输出，发布运行摘要并上传 Codecov。

交叉编译及本地 mock 不代表原生平台或公网 CA 验收。

[Unreleased]: https://github.com/AsterCommunity/AsterACME/compare/v0.1.0-alpha.5...HEAD
[0.1.0-alpha.5]: https://github.com/AsterCommunity/AsterACME/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/AsterCommunity/AsterACME/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/AsterCommunity/AsterACME/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/AsterCommunity/AsterACME/compare/375db2cc0a355a706a33e0b9aec1f9aa5cfbbd71...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/AsterCommunity/AsterACME/tree/375db2cc0a355a706a33e0b9aec1f9aa5cfbbd71
