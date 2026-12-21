# DNS 后端、状态机与宿主边界

## 所有权

`aster_acme_dns::backend` 定义后端 ID、字段描述符、配置校验/远端 binding/工厂契约及显式不可变 registry。注册项通过 `linkme` 收集，宿主也可调用 `ProviderRegistry::new` 注入实现；重复 ID、坏描述符和未编译的后端失败关闭。CLI 对所有供应商使用同一字段展示和工厂，不维护厂商分支。描述符和运行时构造始终来自同一个 backend 对象。

`aster_acme_dns_builtin` 保存厂商配置、签名、API 解析和状态机，无网络或文件访问。默认 feature 为空；提供 `cloudflare`、`aliyun`、`tencent_cloud`、`huawei_cloud` 厂商 feature。`aster_acme_dns_adpp` 通过同一注册表提供外部后端，保留自己的 wire/process 错误语义。

供应商 feature 在 Cargo 中自动启用 `_http`、`_signed-api`、`_individual-records` 等内部能力，共享模块只判断能力开关，不枚举所有使用它的厂商。下划线前缀的 feature 是实现细节，宿主只选供应商 feature。`HttpRequest.method` 使用 `aster_acme_dns::operation::HttpMethod`，类型及其完整动词集合不按厂商裁剪；仅签名和 HTTP 传输边界转换为 wire 表示。

`aster_acme_dns::operation` 拥有通用 runner，解释 HTTP、保存检查点、读取凭据、等待和完成等 effect，将执行结果作为 event 送回厂商状态机。每次写请求必须消耗一个已经持久化确认的检查点；没有检查点、保存失败、取消或超时均不能启动后续写。宿主限制整批期限和步数，逐记录保留成功与失败，不把 HTTP 200 当作 DNS 或 CA 成功。

`aster_acme_dns_http` 通过 Forge 执行完整请求，不重新序列化签名后的 body，拒绝会被 URL parser 隐式规范化的已签名目标，不重试、不跟随重定向，限制收发大小并覆盖响应 body 的取消和期限。CLI 拥有凭据文件读取策略和命令生命周期内的惰性共享池。嵌入者注入自己的 `HttpExecutor` 与 `PublicationStore`。

`aster_acme_cli_storage::provider_publication` 保存固定 backend/binding/record、版本化非秘密状态，以及同一 data-dir 的进程租约。锁不因 async 等待取消而提前释放。ACME 服务仍拥有材料、CA 推进和回执落盘顺序；DNS solver 共用 CNAME/传播/清理流程，不解释厂商 API。

宿主通过 `operation::dispatch::next` 区分上次调用留下的副作用证据和本次的写许可。读取旧检查点从 `Unarmed(Unknown)` 开始；本次 `save` 成功后才可派发一次写请求。读请求不消耗许可，过期的写请求消耗许可但不派发，也不清除既有不确定性。厂商返回的明确证据与宿主本地失败分别处理，详见[派发表](../../crates/aster_acme_dns/src/operation/dispatch/transitions.md)。

对外的 [AsterACME RFC 0001](../rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md) 定义 ADPP 进程契约；[RFC 0003](../../docs/src/content/docs/rfcs/0003-workflow-evidence.md) 讨论宿主派发。不能拿原生后端检查点替代进程回执。

## 身份与格式

- 后端类型：`com.astercosm.acme.dns.cloudflare`、`com.astercosm.acme.dns.aliyun`、`com.astercosm.acme.dns.tencent-cloud`、`com.astercosm.acme.dns.huawei-cloud`、`com.astercosm.acme.adpp`。
- ADPP wire `protocol`：`com.astercosm.acme.adpp`；相同字符串位于不同语义字段，不用 wire 协议版本推断后端配置版本。
- Profile 名称是用户配置实例，publication ID 是稳定发布身份，两者不代替后端/账号/zone 范围。
- 保存证书定义冻结后端和非秘密 binding，续期沿用；凭据本身不写入定义或发布检查点。
- 状态机阶段不直接持久化 Rust 枚举内存布局，而是版本化、可校验的领域事实。重启从已保存事实重建，重新读取远端，而非恢复旧的已签名 HTTP 字节。

预发布本地布局直接演进：旧 Profile 缺 `backend_id`/`backend_config_version` 或缺 binding 字段时失败，非 `dns_provider` 的 solver ID 不按 Provider 处理，不提供兼容别名、自动迁移或数据删除。ADPP wire v1 请求只发送最终记录名，CNAME 路由留在宿主；旧 provider 需适配此预发布协议变更。

## 实现边界

`aster_acme_dns_builtin::provider::vendors` 拥有各家签名、请求/响应结构、错误码映射、所有权备注与配置约束。`provider::common` 只提供共享状态机和签名原语；错误构造接收厂商适配器产出的 `ApiErrorDetails`，不读取或猜测响应 JSON。HTTP effect 的可选 `operation` 由厂商提供，宿主仅校验字符并展示，不解析厂商请求头；拒绝结果经过检查点保存再报告时保留操作上下文。请求体通过 `Serialize` struct 编码。`_publication-markers` 等内部能力由厂商 feature 自动启用。

共享 `individual` 分为 API 契约、工厂校验、区域发现、发布/清理和事件调度。独立 fake-provider 测试验证状态机；厂商测试验证 wire 契约；CLI loopback 测试验证持久化和宿主写入许可。

## 单记录与无原子标记的所有权

Cloudflare、DNSPod 与阿里云共用单记录发布生命周期：执行器负责分页、读写和检查点，阶段转换是 `individual/decision.rs` 中的纯函数 `next(context, phase, observation)`，测试遍历全部阶段×观测×上下文组合。厂商能力用函数指针声明（`ZoneSource::{Discover, ByName, Pinned}`、`Marking::AfterCreate`、`BeforeCreate::{Ready, ReadZone}`），执行器在等待响应的阶段里带着对应解析函数，不在响应到达后再匹配能力；补写备注的函数作为数据进入决策表的上下文，表只在 `AfterCreate` 分支产出 `Then::Remark(remark)`。共享层不认识 TTL：创建前厂商可要求一次 zone 级读取，读到的内容对共享层不透明，TTL 的范围、默认值和截断都在各厂商唯一的 `request_ttl` 中。每个写请求都在保存写入意图前构造。请求构造的失败只有三类：用户可修正的配置（配置后端时报 `configuration_error`，操作启动时为 `LocalFailure::Configuration`）；已保存状态（启动时用 `valid_zone_id`/`valid_record_id` 统一校验，之后再解析或编码自身结构失败即 `OperationError::Invariant`）；本地运行时（随机源不可用，`LocalFailure::Runtime`，`internal_error`）。本地失败与不变量在发布可能已写入 DNS 后由 runner 报 `unknown`，厂商应答证明的副作用保持不变。厂商模块各自解释错误并签名。逐页读取的结果必须完整且 ID 唯一。找到最终 TXT owner 的最长 zone 后先保存 zone 身份。后续调用沿用已保存的 zone。匹配同值集合为空时，`create_intent` 同时表示空的发布前同值快照。有记录时先保存 `preexisting` 和所有匹配 ID。

- 阿里云 `AddDomainRecord` 不接受备注，独立的备注更新无法给创建请求提供原子标记。发布前发现的同值记录一律保留并拒绝借用。创建响应的 `RecordId` 保存为 `remark_intent`；首次补写和重启均先按 ID 核验记录，只在备注为空时保存新的写入意图再补写。备注已匹配时直接保存 `marked`，其他备注拒绝覆盖。丢响应后同值出现或消失都不足以接管记录或重放创建。
- DNSPod 的 `CreateTXTRecord.Remark` 随记录写入。只有已有 `create_intent` 且发现唯一、精确匹配的本次标记时，才可在丢响应后保存 `created`。其他 publication 的值拒绝借用。单条已启用的默认线路用户同值记录可借用并保留。
- 发出创建回执前重读 ID、zone、owner、类型、值、线路、启用状态和有效 TTL。两家都核对各自备注，包括 `delete_intent` 恢复后的删除重试。清理要求 journal ID 等于回执 ID，并核对当前记录元组后保存删除意图。只有厂商明确的对象不存在错误可确认缺失。
- 明确拒绝需要先持久化才能再次创建。传输结果未知、结构错误或无法解释的错误代码均保留创建意图。退避下限由 solver 随签发 journal 落盘。凭据和厂商原始报错不会落盘。

## RRset 覆盖

Cloudflare 使用单记录对象及 publication comment（随创建写入），不使用 RRset 全量覆盖。显式 `zone_id` 时读取该 zone 核对；自动模式从完整 owner 逐级缩短，逐个按名称精确查询，第一个命中即最长匹配。`token_file` 在生命周期开始前经宿主读取。0.1.0-alpha.4 写出的 `{"<phase>": true, "zone_id"?}` 检查点只在一个转换函数中读取，恢复时重新解析 zone 并核对已保存 ID。其他 AsterACME publication 的同值记录拒绝借用，以避免创建者清理时破坏借用者的验证。

华为云检查点为 `{project_id, zone?, phase}`；发布决策是 `operation/plan.rs` 中的纯函数 `decide(context, phase, observation)`，覆盖启动、观测到的 RRset 与写入结果三类观测；确认的清理写入保存为 `cleanup_written`，冲突重试受每次调用的写入预算约束。0.1.0-alpha.4 写出的七种变体只在 `operation/checkpoint.rs` 的转换函数中读取。

### 华为云：明确不保证原子性的 RRset 后端

`huawei_cloud`（#41）使用独立厂商状态机，描述符为 `best_effort_rrsets`。它不伪造 revision，也不承诺一定安全。公开 API 未提供可验证的 ETag/If-Match/revision 前置条件，因此读取、合并和 PUT/DELETE 之间，控制台、其他 data-dir 或外部客户端的并发写入可能被覆盖或误删。写前重读、进程锁、description 和写后核对都不能消除这个时间窗。使用者必须自行协调所有写入者；推荐给 ACME 分配专用委派 owner。

- 公网 zone 使用 marker 分页，按最终 TXT owner 的最长标签后缀选取。zone ID/名称随 publication 保存；重启继续使用该 zone。`project_id` 和 region 组成非秘密 binding，凭据可轮换。
- 默认线路 RRset 的 `records` 按 TXT quoted-string 编码；读取能识别多 chunk 和十进制转义，同逻辑值有多个表示时拒绝歧义。合并保留当前其他 wire 值；PUT 只发送 `records` 和 description，使 TTL 和其他未修改字段留在服务端。
- description 中默认使用 `asteracme-<publication_id>=<sha256(value)>` 按分号分隔，保留用户原文和其他 publication 标记。provider 可覆盖备注格式；阿里云单记录使用 `acme-<publication_id>` 以满足 50 字符上限，marker 与值绑定，根域/通配符不同值可共享同一 RRset。超过 255 字节或所有权不一致时拒绝写入；不为扩容截断用户描述。
- 无标记同值保留为 preexisting；其他 publication 同值拒绝借用。创建/合并前保存意图，已知响应先保存真实 RRset ID，再重读 ACTIVE 状态、ID、zone、owner、TXT 值与 marker 后产生回执。响应丢失仅在本次意图和完整 marker 可对账时接管，不凭值存在重放写入。
- 清理重新读当前集合，仅减去本 publication 有证据的值和 marker。有其他值时 PUT；没有剩余值才 DELETE。核验 ID 与 marker 后也存在外部竞态。写后再读取确认，后续重复清理使用终态 checkpoint，不再次删除后来重建的记录。华为云对空 description 的更新可能保留原值，因此不承诺清空最后一个 description 标记；过期标记仍不能绕过新 publication 的所有权校验。
- 仅对结构化明确 409 拒绝保存证据后重读合并，单次调用最多四次写入；429/认证/授权等错误结构化脱敏，限频下限随签发 journal 持久化。不确定响应保留意图；pending 状态有界轮询，不能把 HTTP 200/202 当作完成。

官方 SDK revision `3da3be180a23bcbf8f6e668606c6ef26e76e95af` 的 [请求元数据](https://github.com/huaweicloud/huaweicloud-sdk-go-v3/blob/3da3be180a23bcbf8f6e668606c6ef26e76e95af/services/dns/v2/dns_meta.go#L1711) 声明整组 POST/PUT/DELETE，未声明条件写入。签名测试对照同 revision 的 [HWS 官方向量](https://github.com/huaweicloud/huaweicloud-sdk-go-v3/blob/3da3be180a23bcbf8f6e668606c6ef26e76e95af/core/auth/signer/signer_test.go)。这只证明公开契约边界，不断言未公开的请求头能力。

## 扩展和验证

新增供应商在 builtin 中增加独立 feature、配置/描述符和注册项，实现自己的 `OperationFactory`，不修改 CLI。新增 effect 只有出现真实的通用宿主执行需求时才扩展，不把厂商流程搬入 runner。

常规验证使用厂商 API mock、实际文件 checkpoint/跨进程锁和 ACME 服务 loopback，覆盖断点、未知副作用、条件冲突、部分成功和脱敏。feature 矩阵分别构建默认关闭/单厂商/CLI 关闭和开启厂商的组合；release 另检查实际注册项仍可发现。真实 Cloudflare 和公网 CA 验收必须单独记录。
