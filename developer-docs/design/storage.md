# 存储查询、平台发布与恢复

本文描述当前实现；长期边界见[项目契约](../project-contract.md)，验证记录见[测试入口](../testing.md)。

## 标准库优先与桌面平台存储

最低 Rust 1.99.1 已覆盖 1.89 稳定的 File::try_lock/unlock；账户/配置租约与 panic 报告锁均使用标准库，移除 aster-fs 的 workspace/成员/lockfile 依赖。FileLease 仍负责显式释放，配置有限等待、取消后持锁完成写入及对象外置锁路径不变。AsterFs [#4](https://github.com/AsterCommunity/AsterFs/issues/4) 固定生态职责：补充标准库缺口而非封装每个 std::fs 操作，不承担 fs2/fs4 接口兼容义务；[#3](https://github.com/AsterCommunity/AsterFs/issues/3) 跟踪可信目录安全打开。模块顶部 TODO 标明尚未上游交付的身份/链接检查及持久化能力。

state_file 集中必要平台差异。Unix 复用 Forge 的目录描述符 IO 并保留 owner、单链接和 0700/0600 检查；Windows 使用标准库读写/替换及最小 winapi-util 句柄信息查询，拒绝 reparse point/托管文件硬链接，不管理 ACL。Windows 原子文件替换前同步文件；目录仅验证可访问，不把缺少目录 flush 的实现冒充 Unix 的目录持久化保证。普通 IO 和锁不要求依赖 AsterFs。平台检查 future API 真正交付后再替换临时适配。

世代晋升与恢复由 `issuance::promotion` 的显式状态机（`Promotion`、`PromotionEvent`、`PromotionEffect`、`next()`）承担：`observe()` 只读采集 catalog 选中世代、视图与 journal 生命周期，`plan()` 由观察一次推导出状态与视图动作（`RecoveryPlan`/`ViewAction`），`verify_plan()` 与 `restore` 消费同一份计划，`recovery()` 给出唯一恢复决定，`reconcile()` 与只读预测 `view_matches_after_reconcile()` 共用这一决定。

视图归属按用途区分：`Publication::owned()` 要求副本完整匹配该世代产物，用于继续当作内容使用的视图；`owned_for_removal()` 允许删除中断后缺失的文件，但仍要求链接/标记指向本槽位 journal 所属世代、只含受管条目且现存产物字节等于该世代，用于 `publish` 替换、`restore` 删除与 `remove_previous`，因此部分删除的副本在下一次协调可续做而非永久 `Unverified`。空副本目录视为可恢复；非本工具写入或内容不一致的视图报错保留、绝不删除。Copy 发布把活动视图保留为 `.in_use.previous` 回滚副本前，若它是 catalog 当前选中世代，必须先通过完整 `owned()` 校验；部分副本只能作为删除或重建的依据，不能作为回滚副本。

普通证书租约通过 `CliIssueStore::lease` 触发 `reconcile()`，执行视图还原/副本清理/校验并补写已提交代的 `Completed` journal（先校验源产物与恢复后实际保留的副本，再修改视图或删除 previous；校验失败为不写盘且不阻断租约的 `Unverified`）。槽位本身是链接或重解析点时在任何视图读取前拒绝。无 `in_use` 选择时，只有目标经 `owned_for_removal()` 证明属于本槽位、journal 仍为 `Promoting` 且产物校验通过的未提交晋升才撤下视图，其他目标保留并报 `Unverified`。仅在恢复需要重建视图或安装暂存副本时检查暂存路径；补写已提交日志、清理备份或把已有备份移回活动路径不动暂存目录。暂存副本用 `symlink_metadata` 检查、不跟随符号链接：空目录可恢复，链接按目标名核对，含非受管内容报错；部分 `.generation` 标记只在没有制品时接受，完整标记下现存制品必须是该世代源文件的字节前缀。历史清理保留仍被 `.in_use.previous` 视图引用的世代（`previous_view`），直到协调结算该视图。执行模式打开选中世代时使用该协调结果并补完 journal，未验证或不完整即拒绝；正向晋升发布新世代前要求该槽位恢复为 `Settled`，恢复无法验证的槽位不会被新世代覆盖；只读与删除入口不受此限制。

`complete()` 按同一转换表执行 W1 写产物→W2 写 `Promoting` journal→W3 发布视图→W4 提交 catalog→W5 清理 previous 副本→W6 写 Completed journal；W4 返回错误时按磁盘上的实际 catalog 还原视图后返回原错误。阻塞恢复任务持有证书租约，等待方取消也不会提前释放；完整且匹配的暂存副本能继续两次 rename 之间中断的修复。视图机制仍归 `issuance/publication`（`publish`/`restore`/`remove_previous`/`target`/`matches`/`owned`），不再各自判断恢复分支。

Windows in_use 是完整副本目录，含 fullchain.pem/cert.pem/ca.pem/private-key.pem 与 .generation 所有权标记；Unix 保持相对符号链接。先在同级 .in_use-<operation> 准备全部文件，再把旧目录保留到 .in_use.previous，最后把完整新目录改名为 in_use。catalog 提交前保留旧副本；持证书锁重启后按已保存选择回滚或清理。它有两次 rename 间的可见空隙，属于可恢复切换，不保证外部读取者跨平台无间隙或原子交换。私有stage直接写确定名称并同步，部分marker仅接受当前generation前缀，部分产物可在重启时重建；不产生随机atomic_write临时文件。未知用户内容不删除，失败不逐个覆写正在使用的四个文件。

本地托管名称使用跨平台纯校验，拒绝路径转义、Windows 设备名和尾点；DNS 通配符仍在 identifiers 中，自动托管名使用 wildcard- 前缀，不能把 * 放进 Windows 路径。平台原生 CI 矩阵覆盖 Linux/macOS/Windows；交叉编译只证明构建与类型，运行结果需另行确认。


### 删除恢复不是晋升恢复

`prepare_removal` 对 `--all` 直接取得证书锁，不要求先恢复已经删除的 `in_use` 目标。它读取原标记、现存配置和世代，再按[删除确认表](../../crates/aster_acme_cli_storage/src/issuance/removal/recovery/transitions.md)复核确认时的标记。缺少配置且仍有世代，必须有本范围的 `all` 标记才允许恢复；无标记、无配置且无世代只尝试移除空目录。`--history` 使用 `.removed` 改名流程，不继承 `--all` 的许可。设计理由见 [RFC 0004](../../docs/src/content/docs/rfcs/0004-durable-recovery.md)。

### 版本边界

`cert.toml` 是选择目录，`operation.toml` 是世代日志，不能通过替换单个文件降级。`account.toml` 和 `operation.toml` 的兼容读取只承诺 alpha.4 v1；只读解析不写回，后续保存写 v2。文件布局与升级操作见[备份与迁移](../../docs/src/content/docs/admin/data-dir.mdx)。

## 存储查询与资源边界

`aster_acme::storage::account` 提供账户 metadata/key/rotation 契约，`storage::issuance` 提供证书 store/session 契约，`storage::query` 定义 `AccountQuery`、`IssueQuery`、完整定义匹配及版本投影。实现无文件系统依赖，文件适配器仍在 cli_storage，数据库适配器可用相同查询语义。

CLI 将查询条件交给 storage，负责交互、歧义处理和渲染。name 查询避开无关目录；operation/in_use 避开无关 journal；Managed 投影支持 list/renew --all，每个托管名一行且保留无 in_use 项作为显式 skipped。show 默认为 CurrentOrUnfinished；显式历史保留全部；revoke 只选择已签发世代；resume 和相似申请经查询谓词筛选。执行资格仍在持锁事务复查，查询结果不授权 mutation。

账户 list --verify 只刷新被验证账户的快照，不重新枚举目录；单次及批量证书操作的 Ctrl-C 等待任务由 RAII guard 管理；部署共享只读产物，阻塞写入保留租约直到完成。签发后部署事件与手动 deploy 共用事件生成、日志和表格渲染，人类报告按证书完成→空行→Started deployment→发布/reload→部署列表排列；JSON 仍只有一份结构化结果。

部署配置/目的路径归storage的 `issuance/deployment/{targets,permissions,update}`：跨证书配置锁先于证书租约获取，add/update/open均检查路径所有权；证书租约覆盖发布与reload，配置锁在open完成后释放。路径检查展开目录目标并规范化父路径，拒绝跨绑定覆盖和写入托管状态，已有目标暂时无法规范化时也拒绝新增、更新或打开部署，并报告证书/部署身份；无法证明无冲突时不按原始字符串放行。目录恢复后可重试，不引入第二份目标注册表。update只更改配置；Reloading/ReloadUncertain及其generation跨配置更新与续期保持，其他状态按变化重置检查点，保留原目标文件。部署会话先校验证书链、公钥与SAN匹配保存DER，PEM私钥从该DER生成。产物发布归 `issuance/deployment/publication`：全部选定文件先在各自父目录暂存、设权、同步，完整prepare成功后才进入commit逐一替换。临时文件集合通过RAII持有，准备失败不改现有目标并清理临时文件；提交前重新检查整组路径，单个替换前再次检查；整组替换后有界读回并核验长度、SHA-256、文件身份和适用 Unix 权限，通过后才允许 reload。Unix 保留可读写暂存句柄，因此明确配置 000/仅写权限仍可核验；路径必须继续指向该文件。失败诊断列出此前完成替换的路径，并说明失败路径也可能已生效、当前文件集可能混合；只保存路径和阶段，不保存产物内容。核验不消除逐文件切换窗口，也不能保证核验后的外部修改。Unix发布适配器只打开最终父目录，不要求祖先目录可读；初始路径解析由内核按搜索权限遍历。在prepare时保留父目录句柄，以openat/renameat/unlinkat及句柄sync完成暂存、替换、清理与持久化，避免最终路径检查后的父目录替换重定向IO；路径身份复核只负责提前失败。初始父路径解析仍需要可信祖先，Windows路径适配器仍依赖父目录及祖先受信任。目录路径保持稳定，直接发布普通文件，不使用部署链接或目录交换；整组原子切换不作保证。手动及自动执行在取消后仍等待已启动发布并保存结果；发布失败记录PublishFailed，发布成功但取消阻止reload时记录PublicationComplete。已有Reloading/ReloadUncertain在显式重试的发布期间保持，直到新reload获得确定结果；发布或reload副作用尚未开始就取消时，通过会话完整恢复前一个binding快照（含generation、重试次数、期限与错误）；恢复前核验配置和当前持锁快照，不用重新绑定当前代次的save_state模拟回滚。命令出口保留已产生的部署报告和事件。崩溃可能留下Publishing，显式重试重新发布完整选定集合；只有publish返回成功才reload，不自动回滚或宣称服务已加载。进程崩溃不保证临时文件自动清理。

`pending_generation` 独立记录已签发但尚未发布的 generation。自动发布在任何副作用前持锁保存该意图；取消、进程退出或 deadline 保留意图，daemon 只对当前 in_use generation 恢复它。进入 Publishing 后消费意图并以实际 generation 保存状态，成功 Deployed 或配置变更清除意图，不把旧 generation 伪报为新 generation 已部署。

CLI部署执行逐目标收集错误，库存/打开/锁失败不冒充空列表或历史成功；执行事件独立于保存的绑定状态，报告同时保留本次execution_error与历史状态。reload适配使用Forge的`aster_forge_process`管理Unix进程组和Windows Job Object；取消时Drop触发清理、超时终止并有界回收；启动后wait失败记录ReloadUncertain，不与可重试的spawn失败混淆；stdout/stderr并行排空且每路每次只收集64KiB。手动输出实时显示，自动输出随统一部署报告显示；内容仅存本次events，不持久化到cert.toml，不承诺自动脱敏或终止主动脱组的daemon。

`aster_acme_cli_storage::issuance::ValidationMethod` 定义七种 `solver_id` 与挑战类型的对应关系。只有 CLI 启用 `clap` feature 读取参数名和菜单帮助。存储保留未知 ID 和原配置；`SavedSolver` 只识别 DNS provider 的类型化 `ProviderName` 引用，不解析整个后端配置。手动/自动准入及执行配置校验仍由 CLI 负责。

新申请输入补全由 CLI 的 cert/interaction 模块负责，所有显式与交互配置调用同一个 validation::configuration 校验。输入步骤在账户选择、config初始化、私钥创建和 CA discovery 前完成；恢复/续期沿用保存定义，不进入新申请向导。交互菜单复用 ValidationMethod 的 ValueEnum 注册表/帮助描述，不维护平行方式列表。

Windows状态写入只保证替换完成和进程重启恢复；临时文件先sync，但尚无持久化rename目录项的机制，不承诺掉电事务。账户删除和轮换确认以原账户身份/事务快照为条件，重新持锁复核。普通账户写任务共享操作租约，取消等待不提前放锁；同一换钥会话的stage/save/commit串行化。Confirmed换钥恢复只提交本地状态，不依赖directory。已保存签发以稳定账户ID、directory和kid匹配；历史指纹仅继续绑定原验证材料，不要求等于轮换后的签名器指纹。

证书调用在CA发现前建立同一取消/deadline，自动部署继承剩余预算，取消后不启动部署；批量不从外层丢弃可能已经提交产物的事务。人工验证确认由crossterm读取线程管理回显与终端状态，空闲时仍有界轮询取消/整体期限；shutdown先取消stop令牌，线程自行恢复raw mode后再join，不分离线程或跨线程强制恢复终端；Esc/Ctrl-C作为CLI取消，终端IO失败独立报告。Webroot清理将路径实际对象移入私有临时目录再核验；身份改变则无覆盖恢复，恢复冲突保留隔离内容并报告位置。

新建账户/证书/锁目录及issuance generation在允许远端副作用前同步父目录项（Windows仍仅有进程恢复保证）。协议metadata保存必须匹配仍存在的初始化账户，不能重建已删除身份。Managed/当前查询若catalog所选generation缺失则报告不一致，不静默隐藏证书。

ARI维护使用`IssueQuery::ari_due_at`和`IssueStore::observe`（返回`ObservationSession`）：先裁剪到当前世代并筛选期限，再获取证书锁重验。维护周期通过`IssueStore::certificate_names`按名称逐份查询，使单张证书的读取错误成为带名称、阶段与类型化错误的独立结果，不掩盖其他证书；`query` 本身仍对匹配的错误返回失败，持租约操作维持原有语义。观察会话复用身份、catalog和journal校验，但不要求加载固定key/CSR；原`open`继续严格验证执行材料。计划写入仍由Session保留IO许可与租约，详情见[生命周期契约](../certificate-lifecycle.md)。

## 续期与部署检查点的条件写入

`aster_acme::renewal::admission` 拥有续期时间、失败退避资格和历史子请求的提交证据判断；generation 适配器仅在租约内加载 catalog／journal、核验 `in_use` 与材料后调用它。准备失败的写入先比较原 operation 和 retry 快照，避免同一失败重复计数或覆盖并发成功；准入不读取私钥。CA Retry-After 与未知结果屏障由库统一解释。

部署检查点 cert.toml schema 保持原平铺字段；`DeploymentBinding` 在内存中持有 `checkpoint: DeploymentCheckpoint`，serde 经私有 `BindingRecord` 双向转换，写回逐字节不变。库的 `aster_acme::deployment::next()` 是唯一阶段转换表（`Idle`/`Publishing`/`Published`/`Reloading`，事件 `DeploymentEvent`，结果状态与 `Persist`/`Nothing`）；存储的 `DeploymentSession::apply()` 是唯一持久化入口，`Persist` 时以完整绑定快照 CAS 写入，失败不改内存状态。读取 cert.toml 时拒绝无 `generation` 的非 `configured` 阶段并指出文件与字段。配置、材料会话和条件写入分别归 `deployment/{configuration,session,checkpoint}`，实际逐文件发布仍归 `deployment/publication`。阻塞写任务持续持有租约，取消等待不提前解锁。

## PKCS#12 部署材料

`DeploymentTarget::Files` 的可选 `pkcs12`、`pkcs12_password_env`、`pkcs12_password_file` 是扁平字段。binding 只保存密码来源引用，目录目标仍展开四个 PEM 文件；库的部署状态机不感知文件集合。storage 的 `open_deployment` 在 `spawn_blocking` 内读取来源或接收本次交互 override，构建零化持有的 bundle 后作为 `DeploymentArtifacts.pkcs12` 交给已有 `PreparedPublication`；其权限使用 key_mode。未准备 bundle 的 p12 目标拒绝发布，不用空文件代替。来源读取和加密失败发生在任何目标替换之前，不能改写历史成功状态。

`issuance/deployment/pkcs12` 拥有 RFC 7292 DER 模型、Appendix B SHA-256 MAC KDF、PBKDF2-HMAC-SHA256 与 AES-256-CBC。PBES2 使用 UTF-8 密码字节，MAC 使用带终止 NUL 的 BMP 编码，friendlyName 使用不带终止 NUL 的 BMPString；叶证书与私钥共享 localKeyId，CA bags 不带该 ID。可见字段和密码来源语义以 [CLI 契约](../cli-contract.md#证书部署) 为准，互通证据见 [签发测试](../issuance-testing.md)。
