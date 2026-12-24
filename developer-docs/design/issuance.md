# 签发协议与挑战发布

长期边界见[项目契约](../project-contract.md)，命令与参数见[CLI契约](../cli-contract.md)，证据见[签发测试](../issuance-testing.md)。本页描述当前实现，不提供尚未接入的builder或provider示例。

## 签发主流程与独立的发布、通知状态机

`Workflow::run`接收IssueIdentity、dyn IssueSession、dyn ChallengeSolver、IssueExecution和可选的OrderAdvice，是唯一的签发入口。core决定下一步动作，protocol提供wire模型，服务推导材料、保存检查点、通知CA和轮询。`issuance::next` 处理签发阶段，`workflow::next` 处理挑战通知，`publication::next` 处理验证材料的发布、回执和清理。三者不共享一个提交标志，见 [RFC 0003](../../docs/src/content/docs/rfcs/0003-workflow-evidence.md)。CLI实现manual_dns、dns_persist、dns_provider、manual_http、webroot、standalone、tls_alpn，不再维护第二套协议流程。

四种`ChallengeMaterial`均为具名子模块类型：`dns01::Dns01Record`、`dns_persist::DnsPersistRecord`、`http01::Http01Response`和`tls_alpn01::TlsAlpn01Response`；各模块拥有材料定义、派生和方法约束（含IP标识符的HTTP Host括号形式与TLS反向名SNI），公共`KeyAuthorization`只拥有token与账户绑定及共享摘要。DNS Persist的`issuer`与`account_uri`子模块分别拥有issuer集合规则和哈希URI规则，记录本身拥有TXT格式及复用范围。

`ChallengeKind`集中以穷尽match声明directory准入、`PublicationLifetime`、发布前账户证明要求、标识符类型能力及ack身份字段。IP标识符（RFC 8738）只能进入HTTP-01/TLS-ALPN-01；DNS方法与IP的组合在请求校验与执行准入中拒绝，CA未提供兼容方法时不产生ack。`check_execution`在新订单准入时统一校验方法所需元数据；`create`只处理通用newOrder，授权编排根据能力要求执行账户控制权证明。纯`issuance::authorization`负责选择challenge、调用材料所有者、检查固定材料并设置检查点，服务负责保存、网络和solver调用。恢复、清理、完成提示及续期快照共用发布生命周期；持久化与通用编排不解析TXT策略。

IssueRequest保存域名集合、账户、密钥算法及固定验证实现/配置。每个世代独立key/CSR，material.sha256绑定固定字节。恢复沿用保存的材料及配置；相似未完成查询按完整定义匹配，不按主域名猜测。

## 提交与恢复

`IssueRecord.lifecycle` 只记录本地动作和变更响应。订单、授权快照与时钟由 `status(now)` 统一解释，优先级为固定 CSR 拒绝、创建响应、无效订单、缺失 Location、授权失败、本地过期，最后才是完成或进行中。选择恢复候选时故意不看过期时间，执行时才指出已过期；缺失 Location 可以选中但不能重新提交。续期的 `blocked_reason` 是枚举，不再从诊断文字推断。

[签发迁移](../../crates/aster_acme_core/src/issuance/transitions.md)、[挑战确认](../../crates/aster_acme_core/src/workflow/transitions.md)和[发布检查点](../../crates/aster_acme_core/src/publication/transitions.md)由核心 `next()` 生成。下载后以 `Promoting` 交给 `IssueSession::complete`；存储写入链和恢复检查点，沿用世代晋升状态机，目录提交后才用 `committed()` 补写 `Completed`。`Cleaned` 不再用于发布，保留 ID 与已有回执用于排查，不保留路由。`publication_retry_at` 独立于发布阶段。

1. newOrder前保存创建意图；201响应先保存Location再解析body。无 URL 且结果不确定时拒绝自动再下单。若 `badNonce` 已明确拒绝请求，且缺少替换 nonce 或重签准备失败，`CreationFailed` 记录原 HTTP 状态、Problem 和等待下限，不记录本地准备错误；调用方仍收到完整 `RetryPreparation`。只有后续续期可按准入规则另开世代，不在原世代重放。
1. profile（draft-ietf-acme-profiles，https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles）属于请求定义：newOrder提交单数`profile`字段，按directory广告校验可用性（未广告或metadata缺失即拒绝，CA拒绝原样保留）；显式`--profile`优先于账户默认，已保存证书定义固定原选择，元数据漂移不触发隐式替换，订单回显不同profile按身份不一致拒绝。
2. 保存全部验证材料后调用ready；返回false产生action_required。人工方式首次脚本执行先展示材料，后续显式确认。
3. ack在发送前一刻保存Submitted，发送前失败不留下Submitted。明确4xx Problem拒绝时恢复NotSubmitted供下次显式调用重试；超时/传输错误/5xx保留Submitted，不重放。newOrder意图与finalize的Submitted同样只在发送前一刻保存。
4. `finalize` 只提交固定 CSR。HTTP 408/429 优先按延期处理，不按 Problem 名称判断。其余带 Problem 的 4xx 中，`badCSR` 是终态，保存原始 HTTP 证据并拒绝恢复；`orderNotReady` 在本次轮询预算内继续查询，其他明确拒绝需显式恢复。只有重新查询到 `ready` 才能重试。结果未知时只轮询，不重发。
5. valid后下载并检查PEM、SAN、公钥、有效期及相邻链签名，写完整产物与回退计划，再发布in_use视图、提交catalog，最后Completed。提交失败按实际catalog恢复视图。
5a. 下载阶段（RFC 8555 §7.4.2）先验证默认链。在需要名称匹配或交互选择时，按 RFC 8288 解析响应 `Link; rel="alternate"`，忽略无效、重复及自引用链接，超过 8 条不同的可用链接则失败。候选须通过既有验证并与默认链共用同一张叶子证书。显式默认、无偏好且无选择器均跳过发现。长期偏好保存链顶名称；仅在名称唯一时跟随，名称缺失或歧义时回退 CA 默认并告警。一次性 `--chain` 未命中或歧义时保持 `Downloading`，可在终端恢复同一订单；长期软偏好不会阻塞续期。`complete` 持久化选定链及世代身份后提升 `in_use`；本次接受默认链不创建或清除定义中的长期软偏好，新定义没有偏好时仍保持未设置。候选 URL 不落盘。

链软偏好回退的 `requested` 与类型化 `reason`（`unavailable` / `ambiguous`）随 `IssueRecord.chain_fallback` 保存，CLI JSON 直接复用该记录，不依赖人类进度事件。已验证候选按链顶指纹去重，保留默认候选与同名不同指纹的真实歧义。

catalog 已选择但 journal 仍为 `Downloading` 的世代，在显式恢复和续期准备时共用产物校验与 journal 收敛逻辑，不重写已发布文件。到期库存查询把具有实际链身份和续期计划的此类记录作为待恢复候选返回，保留原阶段且不读取私钥；执行路径必须持锁完成产物校验后才应用续期准入。已提交产物检查固定材料、SAN/公钥、签名、链身份和派生文件字节，不把叶证书当前已过期当作损坏；新下载候选仍须检查当前有效期。

账户ID、directory和kid绑定签发身份；轮换后的当前签名器可继续旧申请。旧thumbprint继续绑定原挑战材料，不被新密钥替换。授权/选中challenge终态保留Problem并拒绝恢复；已valid订单不会因历史challenge记录而错误阻止下载。

`dns-persist-01` 按[固定草案版本](../rfc-reference.md#dns-persist-草案实现2026-11-14)推导域名与账户绑定的哈希URI，不要求token。展示发布材料前用当前账户密钥向精确kid执行空payload的POST-as-GET并要求valid；检查失败不调用solver或ack。`ChallengeMaterial::DnsPersist01`保留逻辑TXT，CLI独立展示255字节分片。成功或明确失败均不清理长期记录，也不返回临时cleanup提示。

续期的`RenewalPredecessor.retained_validation`保存来自同一账户/定义的已签发世代快照，保持租约内核验和不可变身份检查；当CA已直接返回valid授权而无需新挑战时，仍将快照带到下一代。服务优先复用仍满足当前issuer/prefix/owner/通配符范围的记录，不因换钥改写已发布hash；无法复用则推导新值并要求重新发布。CLI只自动确认与前任快照完全一致的材料，`--yes`仍不能把首次新材料视作已发布。快照保存类型化`ChallengeMaterial`，只保留匹配方法的长期材料；owner/scope相等由材料所有者判断并替换，临时、错配和重复材料不进入复用快照。CLI也只对长期且完全相同的材料免确认，不累积全部历史hash。

链选择与软偏好确认继续使用统一 `inquire::Select` / `Confirm`。菜单预选的 `Follow CA default` 是独立策略项，全部具体候选保持原始候选索引，当前默认链仅追加 `[current CA default]` 标记。菜单行直接绑定 `ChainDecision`，不通过标签或行号偏移推断链身份；选择任意具体链均可确认保存软偏好。仅剩一条有效链时也调用选择器，非交互且无偏好仍直接使用 CA 默认。由于当前 inquire 输入读取不可注入期限，终端控件在同一可执行文件的内部子进程运行，只接收非敏感显示标签；持有事务的父进程每 25ms 检查退出、取消和期限，返回前终止并回收子进程，再恢复终端模式。子进程不创建 runtime、不打开账户或证书存储，不遗留不可取消的后台提示。

执行在CA发现前建立同一取消令牌/deadline，发现、确认、轮询及自动部署共享剩余预算。request_timeout只限制单次请求，max_polls限制本次订单轮询轮数。默认local poll_interval为5秒，不缩短有效Retry-After；每轮展示计数和等待来源。

只读verify不调用ready、ack、finalize或清理。IssueSession.record读取最新持久化状态；每会话IO串行，后台任务携带许可和租约到写完，即使上层等待取消也不提前解锁。

## 统一建议性预检

库 `aster_acme::precheck::Runner` 为显式调用的检查器提供每阶段默认5秒预算、取消和整体deadline，返回带输入索引的结构化Report；本地超时保留完成项，并标记TimedOut/NotChecked。检查器由应用注入：HTTP归aster_acme的precheck-http，CAA/TXT归validation的precheck-caa/precheck-dns。CLI `cert/precheck/{caa,dns,validation}` 仅负责调用时机和展示；solver负责发布材料，CAA不会成为签发状态或执行资格。普通不匹配、解析错误和本地超时只提示，CA最终检查；JSON仍只输出既有业务报告，不夹杂人类预检日志。

系统DNS初始化由`validation::resolver::system`统一处理，`InitializationError`区分读取系统配置与构造解析器，并通过Error::source保留Hickory原始错误。`Txt::system`和`SystemLookup::new`直接返回该类型；`Failure::Unavailable(Unavailability)`区分CA未公布caaIdentities与解析器不可用，`Failure::LookupFailed { cause, detail }`保留失败步骤类别（名称校验、DNS查询、HTTP请求），脱敏原因只用于展示。CLI按原有输出边界转义后显示具体原因，JSON仍不输出人类预检日志；`Failure`携带String后使用Clone而非Copy。

仅保留诊断，不vendor、patch或重写Hickory：不移除IPv6接口标识、不跳过失败的nameserver、不添加公共DNS回退，也不修改系统配置。macOS带`%en0`的地址若被当前Hickory拒绝，预检会明确报告`cannot load system DNS configuration: ... invalid IP address syntax`，仍由CA独立验证。

库默认不启用预检，`Workflow::run`只在调用方传入`OrderAdvice`（CLI的预检阶段）时于newOrder前执行建议检查；CLI默认启用自己的precheck feature，关闭后仍可正常签发。CLI在统一`precheck::with_validation`装饰器中对solver已就绪的DNS-01/DNS-PERSIST-01材料执行TXT建议检查、对HTTP-01执行HTTP检查，发布solver本身不隐式做网络预检。嵌入者可自行选择检查器并通过Runner::new覆盖默认预算。

issue与renew共用Foreground：directory发现后、首次newOrder前检查全部DNS标识符；RFC 8659 CAA只覆盖DNS名，IP标识符输出“不适用”观察（RFC 8738 §9.1由CA策略决定），不做DNS查询。恢复已有订单或已提交的创建不重复查CAA；directory未广告caaIdentities时输出无法判断，不根据CA URL猜测身份。CAA阶段所有SAN共享5秒，保留已完成观察，超时后的未检查项为未知。

`protocol::DirectoryMeta.caa_identities`对应RFC8555 §7.1.1，多个issuer是任选匹配，不要求全部发布。`core::caa`按RFC8659处理issue/issuewild、加法授权和未知critical；`validation::caa`使用系统递归解析器（包含别名跟随），只对原标识符爬父域，遇到首个非空CAA集合停止，不合并父子集合、不查询根。NODATA/NXDOMAIN与SERVFAIL等失败分开。通配符去掉*.查询，有issuewild则覆盖issue；仅iodef不限制。RFC8657账户URI/验证方式逐条匹配，CA参数支持和未知critical支持仍由CA决定，客户端结果只为建议。DEBUG可查看本地记录；INFO/WARN显示标识符、查询来源及匹配／无法判断原因。

## 人工验证与终端

DNS/HTTP本地预检共用专用时限，固定最多5秒，均为建议性，不代替CA验证。HTTP预检复用既有连接池，遵循系统／环境代理，允许内网及回环目标；不执行本地DNS过滤或固定，代理可负责域名解析。保留HTTP/HTTPS跳转次数、端口、正文和总时间限制。普通预检失败或耗尽自身预算时仅警告后继续CA验证；用户取消或整体deadline到达时立即停止执行，不继续CA验证。人工验证确认使用manual/confirmation的crossterm轮询reader，保留默认否、可见输入与编辑，复用inquire布尔解析。reader每次poll最多50ms，并在poll和接受答案前检查取消/整体deadline；shutdown取消独立stop令牌，空闲终端无需输入也会退出。Esc/Ctrl-C取消执行；单纯deadline和stop不改用户取消令牌。reader在自己的线程恢复raw mode，shutdown再join，不分离后台提示、不跨线程改终端模式。

## Webroot文件所有权

根目录只在新申请时规范化一次，所有SAN共用。token决定HTTP路径；操作ID与token摘要决定同级receipt。先写完整内容并sync，用独占hard_link发布，随后同步挑战目录；新建公开文件/目录使用Unix0644/0755，Windows继承权限。不把私钥或CSR写入webroot。Unix从可信根固定子目录句柄，所有创建、设权、hard_link、隔离和删除使用no-follow目录相对操作；Windows用拒绝reparse且不共享DELETE的目录句柄阻止使用中的目录被替换。后台IO任务登记到solver，shutdown等待已启动worker结束后才释放签发租约。

已有挑战目录从不自动修改权限；适配器只保证自己新建的目录为公开可遍历权限。webroot就绪后可做短时建议性HTTP读取，CA仍是最终可达性判断者；运维者需确保现有HTTP服务器能穿过既有目录层级。

已有相同内容借用，不覆盖冲突内容。拥有文件的target和receipt必须是同一对象且内容未变。终态清理先把实际路径项移入私有同级临时目录再核验；确认归属才删除，身份变化则无覆盖恢复。恢复冲突保留隔离内容并报告位置，不删除替换后的用户文件。

成功或CA明确invalid后尝试清理；失败保留待清理的发布状态，不抹掉证书或原CA Problem。取消、超时、轮询上限和结果未知保留材料；manual实现只返回用户清理指令。

## 临时HTTP/TLS服务

listener统一TCP绑定、最多64条连接、每连接5秒期限、任务回收和取消。通配监听地址展开为独立的IPv4与IPv6 socket（IPv6强制`IPV6_V6ONLY`），宿主缺失的地址族跳过，其余绑定失败在调用方获准确认挑战前中止；非通配地址按配置原样绑定。HTTP standalone复用Tokio/Hyper HTTP1，不引入Web框架或手写解析；默认0.0.0.0:80，只响应当前材料的规范Host/path GET。RFC 8738 IP标识符的Host为IP字面量（IPv6带括号），表键统一为去括号小写形式，跳过DNS解析。拒绝请求体、绝对代理URI、query、未知域名/路径和其他方法，最多8KiB/32个头，每连接一个请求。

TLS-ALPN默认0.0.0.0:443，复用rustls/AWS-LC与同一listener。每标识符独立P-256挑战证书，单一SAN（DNS名为dNSName，RFC 8738 IP标识符为iPAddress）与critical acmeIdentifier（DER OCTET STRING中的32字节摘要）；仅SNI匹配且客户端提供acme-tls/1时选择，不复用证书私钥，不支持通配符。IP标识符按RFC 8738 §6以IN-ADDR.ARPA/IP6.ARPA反向名作SNI路由键。

restore只重建临时响应服务，不重发ack；run每个返回路径await有界shutdown。宿主直接丢弃future时仍须关闭或丢弃solver，Drop负责兜底。公网端口、A/AAAA、Host/SNI转发由用户负责，不自动提权或停其他服务。

## 外部 DNS 发布检查点

`issuance::publication`拥有发布计划、逐授权回执、限流下限及终态清理的持久化顺序；`IssueService`不解析provider JSON。`ChallengeSolver`只有一套带`ChallengePublication`的restore/ready/wait_ready/cleanup契约；DNS发布的prepare属于`DnsPublication`子trait：prepare只读，返回的最终DNS路由先保存，再允许ready产生副作用。回执只由提供`DnsPublication`的solver返回，其他solver返回回执即违约；cleanup只返回完成项、失败与provider retry_at，不产生回执。ready逐条返回回执和部分错误，先保存成功回执与provider retry_at，再运行独立wait_ready。外部DNS要求全部回执齐全才允许ack；本地TXT检查仅作建议，发布后等5秒检查一次，未确认时额外等10秒再交给CA验证，具体可配预算见[Provider操作](../dns-providers.md)。manual/HTTP/TLS不生成DNS回执。

DNS solver的正常取消由拥有子进程的runner处理，服务不从外层丢弃正在终止/回收子进程的future。HTTP/webroot/manual保持各自的shutdown与worker/终端恢复约束。返回后服务仍检查同一执行期限，CA提交规则不变。

`dns_provider`使用命名Profile与统一后端registry，支持内置Cloudflare状态机和ADPP adapter；路由和receipt都不含provider_custom。恢复沿用已保存CNAME目标；响应丢失时只以同一publication_id重试对账。provider原始错误码、无副作用/未知副作用及本地process/protocol错误分开，DNS路由错误保留resolver原因。CNAME与传播的具体策略、Profile存储和独立清理入口见[Provider操作](../dns-providers.md)。

`issuance::publication::cleanup`可在无ACME客户端/账户密钥时重试已确认终态的清理；逐条保存成功结果，保留失败条目。尚无回执但有保存计划时按原ID对账再清理；未知CA结果禁止调用。它不把本地文件删除当DNS清理。

HTTP 408/429 后，challenge ack 保留 `Submitted`，`finalize` 保存 `FinalizeDeferred`。两者都保存 `Retry-After` 下限。`FinalizeState::Deferred` 允许在等待并重新查询到 `ready` 后重试，但本地过期不足以授权删除申请或清理验证材料。重新进入授权、重试未发送、重试收到 `orderNotReady` 等非终态拒绝，都不抹除此前的延期。只有没有先前延期时，非终态拒绝才进入 `AwaitingOrderReady`。网络超时和 5xx 保留 `FinalizeSubmitted`。

HTTP 拒绝分类共享于 transport，协议特有 Problem 转换仍归各自流程，原文依据见 [RFC 核对](../rfc-reference.md#请求结果和-ttl-原文核对2026-11-18)。
