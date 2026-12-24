# CLI 参数与交互契约

本文件是 account、cert 及后续命令的共同约定。参数来自实际 Clap 声明；新命令复用 `common/args.rs` 的存储/输出和 HTTP 参数组，只暴露自己用得上的能力。

## 确认、输入、输出分别控制

| 参数 | 统一含义 | 不包含的权限 |
| --- | --- | --- |
| `-y / --yes` | 自动接受当前命令所有操作确认 | 不选目标、不填写缺失输入、不自动同意条款、不绕过校验、不强制重放 mutation |
| `--accept-terms` | 注册时同意所选 CA 当前实际公布的条款 | 不确认复用已有账户，不作为永久自动接受配置 |
| `--auto-accept-new-terms` | 注册或 `account update` 时同意当前条款，并持久化授权自动接受未来条款 URL 更新 | 不由 `--yes`、JSON 或隐式 ensure 开启；update 开启只写本地元数据、不发送 CA 账户更新；`--clear-auto-accept-new-terms` 是唯一撤销入口并保留已接受 URL；可与联系人/profile 同次组合 |
| `--verify` | 查询已有资源的 CA 状态，更新观察快照 | 不启动验证、不 finalize、不新建订单 |
| `--json` | 输出结构化命令结果/诊断，禁止提示、ANSI 和人类阶段日志 | 不隐含确认或强制，不猜测歧义目标 |

未来条款更新授权在终端默认否；`--yes` 跳过这项可选授权询问并保持原授权状态，不代替当前条款同意。首次接受条款不报告为自动接受“更新”；只有先前已保存的条款 URL 改变才报告更新。

`account show` 与 `account list` 的 JSON 仍用 `local_state`（`registration_pending` / `registered`）、`deactivation`（`not_requested` / `pending` / `confirmed`）和 `key_rotation`（未换钥为 null）。`account show` 的 `account_url` 在注册前为 null。注册和找回结果的 `recovered` 仍是布尔值。脚本不需要解析 `account.toml` 的 `lifecycle` 对象。

`account update` 的三个 scope（联系人、profile、条款授权）可任意组合，报告逐段给出每个已生效 scope 的结果，组合调用不丢失已提交 CA mutation 的证据；未指定任何 scope 的交互终端由单选菜单引导。全部 directory 校验（profile 广告、条款授权开启所需条款值）先于第一个副作用（联系人提交），校验失败整个调用零副作用；联系人提交后任一本地保存失败时，错误列明已生效的 scope；后续确认被拒绝或取消时仍退出 130，并保留已生效 scope 的说明。开启必须能读取在线 directory：读不到当前条款就失败关闭，不静默开启；CA 未公布条款时仍可开启，报告明确说明本次未接受任何 URL、之后公布的条款自动接受。开启只保存本地委托与精确 URL，不向 CA 发送账户更新；撤销 scope 只修改本地授权并保留原已接受 URL；单独撤销不访问网络，与联系人/profile 组合时也不因其他 scope 读取 directory 而接受新条款。交互菜单选中条款 scope 时，条款同意仍需显式回答，`--yes` 不代替；显式条款 flag 与 `--yes` 同时给出时才跳过该确认。

组合更新的 contacts、profile 与 terms 逐 scope 确认；除显式 `--yes` 外，联系人确认不会跳过 profile 目标的展示与确认。拒绝/取消 profile 确认时，保留已提交联系人证据，profile 与后续 terms 不保存。`account show` 的离线/在线文本均显示 `Default profile`，未设置时明确显示 CA 默认；此本地偏好不因 CA 查询标为远端字段。

联系人更新错误按执行证据区分：POST 前失败明确未提交；有明确 ACME 拒绝时报告该尝试被拒绝；badNonce 后缺少新 nonce 或重签准备失败，保留首次拒绝与准备失败原因，不误报为从未提交；超时、坏响应或不能确认的服务端结果仍为未知，不自动重放；CA 返回 200 与合法账户对象后观察保存失败，诊断保留 CA 已接受与本地保存未确认两项事实，并停止后续 scope。

清除 profile 和撤销条款授权可组合纯离线执行；设置具名 profile 或展示 profile 菜单时，预检、菜单与保存校验复用同一份 directory 广告。联系人/profile 保存成功后，若持锁重读发现授权位相对确认快照变化，或已接受条款已被其他进程改为不同于本次确认的值，条款 scope 拒绝覆盖并报告前序已生效结果。文件保存失败可能发生在替换之后，诊断明确持久化结果未确认，提示先用 `account show` 检查；不承诺失败就意味着原值仍保留。

没有通用的 `--skip-*` 同义参数。--yes 不等于“完全非交互”：终端里的名称选择、输入、独立条款同意仍有自己的条件；脚本应提供完整参数，JSON 或非 TTY 从不弹问题。没有 --yes 的危险操作在交互终端默认否，在脚本中立即给出确认要求。取消交互退出 130。

## 当前 --yes 的范围

| 命令 | --yes 确认什么 |
| --- | --- |
| `account register` | 复用/继续已经存在的本地身份；不代替 --accept-terms |
| `account update` | 替换/清空联系人、设置/清除默认证书 profile，和/或开启/关闭未来条款授权（三个 scope 可组合；条款确认仅对显式条款 flag 生效） |
| `account rotate-key` | 轮换或对账当前保存的换钥事务 |
| `account remove --deactivate` | 删除本地账户并不可逆停用 CA 账户 |
| `account remove` | 删除本地托管账户资料及私钥 |
| `cert remove` | 确认所选申请或显式 --history/--revoked/--failed/--all 的本地清理范围；不会吊销 CA 证书 |
| `cert revoke` | 永久吊销所选版本；多版本仍需明确选择，超时后显式重试沿用原原因 |
| `cert issue --resume <NAME>` | 跳过“Have you published these TXT values?”，然后正常检查 DNS |

人工验证首次脚本调用先返回新材料待办，--yes不能让尚未展示的材料被当作已发布。非TTY/JSON恢复不弹问题；必须--yes显式确认，否则仍返回action_required。终端未带--yes可现场确认；CA始终决定实际授权。`dns_persist`续期只对与已签发前任快照完全一致的长期记录免确认；首次或改变的值仍遵守上述规则。

--yes 不出现在 list/show/switch/recover/version；这些命令没有相同的危险操作确认。issue/renew及后续验证实现均按这里的通用确认语义扩展，不让 --yes 获得额外隐式权限。

## 名称与选择

- account 的单账户命令支持位置 `[NAME]` 和 `-n/--name`，互斥；名称统一为 1–64 位 ASCII 字母、数字、下划线或连字符。
- `cert issue -n/--name` 设置长期证书名称，缺省为首个规范化标识符加随机后缀：域名原样、通配符加 `wildcard-` 前缀、IP 地址加 `ip-` 前缀且冒号替换为连字符（如 `ip-192.0.2.1`、`ip-2001-db8--1`）；自动名称碰撞换串重试，仅用户指定的已存在名称拒绝；`-a/--account` 使用与账户命令一致的名称校验。
- `cert list -n/--name` 筛选证书；`cert show [NAME]` 和 `cert show -n/--name NAME` 等价且互斥。
- `cert issue --resume [NAME]` 从证书名称恢复（终端可省略 NAME 交互选择，脚本必须提供），不与创建用的 -d/-n/-a 混用。`--operation` 接受完整申请 ID，恢复时必须与 --resume 一起使用。
- `cert show --operation ID` 可以直接定位申请；无参数时终端先选证书，多申请再选具体请求，脚本必须明确目标。
- 多申请选择仅显示主域名、UTC 申请时间和状态；界面行身份与显示标签分离，同标签也不会误选第一行。--yes 不跳过这一选择。
- 所有已有账户命令先验证本地身份；只有 register 可以创建缺失的本地身份。不存在账户不进入确认或 HTTP。

## 短参数字典

| 短参数 | 长参数 | 范围 |
| --- | --- | --- |
| `-h` | `--help` | 命令帮助 |
| `-V` | `--version` | 根命令版本 |
| `-n` | `--name` | 账户目标、证书名称/目标/筛选 |
| `-a` | `--account` | cert issue 的账户选择 |
| `-d` | `--domain` | cert issue 的 DNS 域名，可重复 |
| `--ip` |  | cert issue 的 IP 标识符（RFC 8738），可重复；仅 HTTP-01/TLS-ALPN-01 支持，主标识符为首个 `-d`，否则首个 `--ip` |
| `--profile` |  | cert issue 显式证书 profile（draft-ietf-acme-profiles）；优先级高于账户默认，CA directory 未广告时在 newOrder 前拒绝 |
| `--chain` |  | cert issue 本次使用候选链（RFC 8555 §7.4.2 alternate）；按链顶 RFC 4514 DN 大小写不敏感精确匹配，CN 相等兜底；找不到时失败关闭；可用于 --resume，不写入长期偏好 |
| `--preferred-chain` |  | cert issue 保存软偏好并在匹配时使用；本次及后续 CA 未提供唯一匹配链时均回退 CA 默认并告警；可用于 --resume |
|  | `--default-chain` | 本次使用 CA 默认链，不改变已保存偏好；可用于 --resume |
| `-k` | `--key-type` | cert issue 的证书公钥算法，默认 ecdsa-p384（只影响新签发，续期和恢复沿用已保存的算法）；与 resume 互斥。cert renew 的指定值用于更换证书算法并立即签发新版本，与 --all 互斥 |
| `-c` | `--challenge` | manual_dns/dns_persist/dns_provider/manual_http/webroot/standalone/tls_alpn；webroot用-w，监听用--listen-address |
| `-m` | `--contact` | account register/update 的邮箱，可重复 |
| `-y` | `--yes` | 上述命令的操作确认 |

其他参数保留明确长名称，不为每个选项硬配短字母。删除的 order、--solver、-c dns-01、--config 不保留兼容别名。

## 命令参数范围

所有 account/cert 命令共用 --data-dir / --json；下表列出其余业务参数。不是全局参数的选项，不向无关子命令泄漏。

| 命令 | 业务参数 |
| --- | --- |
| account list | --verify；--user-agent / --request-timeout 仅在 verify 时可用 |
| account show | [NAME] / -n；--verify；已有账户 CA 选择；HTTP 参数要求 verify |
| account default | [NAME] / -n；仅本地操作，无 CA/HTTP/注册参数 |
| account register | [NAME] / -n、-m、-k/--key-type、--ca / --ca-directory、--accept-terms、--auto-accept-new-terms、HTTP、-y、成对 EAB |
| account recover | [NAME] / -n、已有账户 CA 选择、HTTP；不创建新密钥/新 CA 账户 |
| account update | [NAME] / -n、-m 或 --clear-contacts、--profile 或 --clear-profile、--auto-accept-new-terms 或 --clear-auto-accept-new-terms（三者可组合，条款两 flag 互斥）、已有账户 CA 选择、HTTP、-y |
| account rotate-key | [NAME] / -n、-k/--key-type、已有账户 CA 选择、HTTP、-y |
| account remove --deactivate | [NAME] / -n、已有账户 CA 选择、HTTP、-y；纯本地删除时无 CA/HTTP |
| account remove | [NAME] / -n、-y；仅本地操作 |
| cert renew | [NAME] / -n 或 --all；--now、-k/--key-type、-y、HTTP、--operation-timeout；定义固定，未到期返回 not_due；指定不同算法时等同 --now 立即签发新版本，新版本晋升为 in_use 时定义随之更新，与 --all 互斥 |
| cert deploy | run/add/list/show/update/remove [CERT_NAME]；show 另接受位置 DEPLOY_NAME，其余部署名称用 -n/--name；add/update 提供目标、reload、权限配置 |
| cert issue | -n、重复 -d、重复 --ip、-a、-c manual_dns/dns_persist/dns_provider/manual_http/webroot/standalone/tls_alpn、webroot的-w、监听的--listen-address、-k/--key-type、--profile、--chain / --preferred-chain / --default-chain；或 --resume NAME / --operation ID；-y、HTTP、--operation-timeout |
| cert list | -n 筛选；默认每个托管证书一行，--history 展开版本；读不出的证书单独成一行错误（JSON 为 name 与 error），命令仍返回 0；不访问 CA |
| cert show | [NAME] / -n、--operation 或 --history、--verify；默认 in_use，HTTP 参数要求 verify |
| cert revoke | [NAME] / -n、--operation、--sign-with account/certificate-key、可选 --reason、-y、HTTP、--operation-timeout；不删除本地文件 |
| cert remove | [NAME] / -n、--operation 或 --history/--revoked/--failed/--all、-y；--keep N（N ≥ 1，默认 1）只与 --history 同用；--all 中断后可重跑同一条命令完成；纯本地，无 HTTP 参数 |
| version | 仅 --json，不读取配置或初始化状态 |

已有账户的显式 CA 选择只用于匹配其绑定，不能修改绑定。--name 表示当前子命令的目标；--account 专门表示证书申请使用的账户，避免两个名字含混。

## 参数组及互斥

- `--data-dir PATH`：唯一状态根覆盖；也可设置 `ASTER_ACME_DATA_DIR`。命令行参数优先于环境变量，未设置时使用平台默认目录；配置固定为状态根中的 config.toml。所有账户/证书操作共用；version/help 不加载状态。
- 常驻 `daemon run` 的周期默认60秒，可设置 `[config].daemon_interval` 或传入 `--interval SECONDS` 覆盖（1–86400秒；CLI优先于配置）。值在启动时加载，修改配置后重启daemon生效。
- `[config].keep_generations`（0–1024，缺省 5，越界拒绝启动）是 daemon 为每份证书保留的已签发版本数，in_use 计入；0 关闭自动清理，手动 `cert remove --history` 不受影响。清理结果只出现在周期报告（JSON 为 `cleanup` 数组，每项 `name`、`status`=removed/busy/failed、`operation_ids`、`error`；failed 时 `operation_ids` 是已经移出证书的版本），不改变周期状态和退出码。
- `--ca` 与 `--ca-directory` 互斥；内置只有公开生产提供商 letsencrypt/zerossl/google。已有账户始终绑定原 CA，显式不同 CA 拒绝，不因选项换成新账户。
- `--user-agent` 与 `--request-timeout`：只在确实需要 HTTP 的命令暴露。show/list 的这些参数要求 --verify。timeout 为单请求 1–300 秒；--operation-timeout 为签发前台总预算 1–86400 秒，与 CA expires 独立。
- 显式 register User-Agent 保存为账户偏好；其他命令覆盖只影响本次。内置默认值不落盘，config 不拥有全局 User-Agent。
- `--contact` 是完整替换列表，`--clear-contacts` 明确清空，二者互斥；缺省输入不当作清空。
- `--eab-kid` 与 `--eab-key-file` 必须成对且只属于注册。秘密从文件读取，不直接放 CLI 参数中。

## 持久DNS验证（草案）

```sh
aster-acme cert issue -n example-cert -a default -d example.com -c dns_persist
# 首次发布 _validation-persist TXT 后继续同一订单
aster-acme cert issue --resume example-cert --yes
aster-acme cert renew example-cert
```

要求CA符合`draft-ietf-acme-dns-persist-02`；具体wire字段和互操作边界见[RFC参考](rfc-reference.md#dns-persist-草案实现2026-11-14)。`--webroot`和`--listen-address`不适用于`dns_persist`。首次人工发布，确认后由CA验证。多SAN逐条展示；通配符显式增加`policy=wildcard`，长期记录保留供续期使用，完成后不显示“可以删除”。记录授予指定账户持续验证权限，用户要撤回时须手动删除对应TXT，而非依赖证书到期或本地`cert remove`。

续期/daemon可免交互复用已签发前任的相同记录；CA要求的issuer/prefix变化、缺失可复用记录或范围变化均返回新材料待办，不能靠自动维护把未发布的新值当作已就绪。可选TXT建议性检查不代替CA验证；关闭precheck构建仍支持此方式。当前不提供`persistUntil`、跨域hash opt-out或DNS写入选项。

## 证书部署

执行部署/添加绑定只查询已完成、当前 in_use 且没有吊销意图的证书；查看/移除绑定查询托管库存，允许已吊销、吊销未确认或没有当前版本的记录，执行时不会发布文件或 reload。部署命令与 show/renew/remove 共用证书选择器：交互终端省略 NAME 时列出托管证书供选择；JSON/非交互必须明确名称，不自动猜测目标。`list` 无绑定时显示空状态和添加提示；有绑定时复用公共表格对齐、表头和状态配色，仅显示保存的执行状态，不宣称服务当前健康。deploy 的证书选择行额外展示 `deployments: none` 或 `deployments: N`，数量来自同一次库存查询读取的 cert.toml，不逐证书另查；其他选择器行不增加该字段。

`cert deploy add [CERT_NAME] [-n DEPLOY_NAME]` 保存一个证书部署绑定并立即执行首次发布。部署名称的命令行输入只通过 `-n/--name` 指定；交互终端省略时提示名称，首个默认建议 default，已有同名时建议未占用的 deploy-N，Enter 接受或编辑，重名/非法输入原地重试。非TTY/JSON省略时在 storage 的证书租约内生成 deploy-<随机后缀> 并有限处理碰撞。接受的交互名称和显式 -n 都在 storage 保存前重新检查唯一性，不静默更改。证书始终是已有托管证书，不生成新的证书身份。

交互终端执行裸 add 时先选择证书、确认或修改默认部署名称，再输入已存在的目标目录，最后询问可选 reload 命令；留空则只发布文件，不启动进程。交互引导只支持目录，精确文件地址需要显式传参。目标使用 `--target DIR`（写入 fullchain.pem、cert.pem、ca.pem、private-key.pem），或独立提供 `--cert-path`、`--key-path`、`--ca-path`、`--fullchain-path`、`--p12-path` 的任意非空组合，只发布指定的产物，不强制配对或依赖。目录模式与精确路径互斥，所有精确目标必须互不相同，父目录必须预先存在且由部署操作者控制；Unix在准备时固定父目录句柄，之后相对该句柄创建、替换、清理和同步；已发现父目录身份变化时拒绝提交。初始路径解析及Windows路径发布仍要求受信任祖先目录，不能把路径检查当作恶意目录替换的安全边界。无效输入会留在提示内重试，取消不保存绑定。脚本/JSON 必须提供 CERT_NAME 与完整目标路径，部署名和 reload 均可省略（脚本不询问部署名），不弹提示。

`add`/`update` 的 `--p12-path PATH` 发布包含叶证书、CA 链和私钥的 PKCS#12 bundle（PFX version 3）。目录模式保持 PEM 四件套；p12 仅通过显式精确路径启用，可与 PEM 路径组合，权限使用 `key_mode`（Unix 默认 0600）。全部材料和密码在 storage 的阻塞准备阶段读取、构建，再复用同一暂存/发布管线；准备失败不改目标、不启动 reload。

绑定**只保存密码来源引用，绝不保存密码值**。`--p12-password-env ENV_VAR` 与 `--p12-password-file PATH` 互斥，且都要求同一次传入 `--p12-path`。`update` 的目标参数整体替换路径集合，切换来源时重传全部需要保留的目标路径。env 来源在每次部署时读取当前进程环境，缺失、空值或非法值使本次部署失败，报告执行错误，不覆盖已有产物或历史成功状态；daemon 必须在启动环境中获得该变量。推荐 daemon 使用 `--p12-password-file`：用户管理的 UTF-8 文件，读取第一行（去除 LF/CRLF，保留其他空白），最多 4096 字节；Unix 使用 0600、当前用户所有、单硬链接的普通文件，拒绝符号链接及组/其他用户访问权限；Windows 继承文件权限，操作者负责限制 ACL。密码文件是用户管理的外部文件，允许空格、中文等原生文件名，也允许父目录归 root 等其他可信用户所有；祖先路径仍须可信，文件自身的所有权、权限、链接及大小检查不放宽。部署目标不得覆盖本绑定或其他绑定的密码文件。密码不可为空、含 NUL 或含 Unicode BMP 之外字符；错误不包含密码值。

只设置 `--p12-path` 而不设置来源是合法绑定。只有交互终端上的显式 `cert deploy run` 会隐藏输入密码，仅本次使用，绝不落盘；`add` 不询问密码，其首次发布会失败并保留绑定，可随后显式 run。JSON、非TTY、续期后部署和 daemon 均不提示；无来源时返回结构化部署错误，且该绑定不进入 daemon 自动重试，必须显式 run 或 update 配置来源。`show`/JSON 只展示 p12 路径与 env 名称或文件路径，无来源时提示运行时输入；不读取密码文件，也不输出密码或私钥。

成功发布的 event 带 `pkcs12_path`，即本次确认发布的路径；准备或发布失败不声明该事实。密码提示取消的 event 带 `cancelled=true`，保留已完成目标报告并停止后续目标，退出码为 130。其他 events 省略这两个可选字段。

```sh
aster-acme cert deploy add example-cert -n java \
  --p12-path /etc/myservice/certificate.p12 \
  --p12-password-file /etc/myservice/p12-password
aster-acme cert deploy update example-cert -n java \
  --p12-path /etc/myservice/certificate.p12 \
  --p12-password-env MY_P12_PASSWORD
```

全部选定文件先在各自父目录完成暂存、写入、设权和同步，再逐文件原子替换并同步父目录；准备阶段任何失败都不改变现有目标，正常错误返回时清理已准备临时文件。提交前重新检查整组目标，拒绝准备期间变成目录或链接的路径。部署直接发布普通文件并保持目录路径，不使用部署链接或目录交换，不保证整组切换。整组提交后有界核验内容、身份与适用权限，失败诊断包含已完成替换路径。提交中途失败可能留下部分更新，核验也不提供整组原子性或后续外部修改隔离；失败记录PublishFailed且不执行reload；显式run重新发布完整选定集合，全部成功后才reload。手动add/run与自动部署均传播取消，等待已启动的文件发布结束并保存结果后才返回；若成功发布但取消阻止reload，保存PublicationComplete；发布失败保存PublishFailed。执行中的reload取消保存ReloadUncertain，不自动重放；reload意图保存后但进程未启动就取消时恢复尝试前的状态，不计为已启动。显式重试在取得新reload确定结果前保留原不确定状态，发布前取消或发布失败不能解除自动执行屏障。手动取消保留本次及已完成的多绑定部署报告和events（JSON亦然），后续绑定不启动，不由命令出口丢弃。进程崩溃可能遗留临时文件，不按前缀擅自清理。Unix 默认0600；add/update 的 `--file-mode 0644` 设置证书、CA链和fullchain，`--key-mode 0640` 设置私钥和 PKCS#12 bundle。输入为3–4位八进制且仅接受000–777普通权限位，在临时文件发布前设置，不修改父目录。权限随绑定保存并用于后续续期；Windows 使用继承权限，显式 Unix mode 明确报不支持，不静默忽略。服务必须能读取配置后的私钥。

可选 `--reload-cmd "systemctl restart nginx"` 按引用规则拆成程序与 argv，不启动 shell。未配置命令时发布完成即 deployed，attempts=0；不会声称 reload 成功。`--reload-timeout` 仅在配置 reload 时限制每次进程及输出收集，默认30秒（1–3600）；`--max-retries` 为额外尝试次数，默认3（0–10）。续期后仍默认自动部署，只有配置了 reload 才执行进程。

手动部署实时展示reload的stdout/stderr，自动部署在证书结果后的统一部署区展示；每条输出注明目标、尝试次数与输出流。每次尝试每路保留最多64KiB，超限继续排空并标记截断；失败和超时也保留已收集内容，错误包含退出状态或启动/等待原因。JSON只输出一个结构化结果，通过events/deployment_events携带输出、level、时间和目标，不夹杂人类日志。进程输出不自动脱敏、不写入cert.toml。超时或取消终止拥有的Unix进程组/Windows Job Object，正常结束也清理残留后代；不保证回收主动脱离该组/job的daemon。超时/中断及已启动但无法观测退出状态均保留ReloadUncertain，不自动重放；只有明确启动失败或已知非零退出才按配置重试。

`cert deploy update [CERT_NAME] -n DEPLOY_NAME` 至少需要一个配置修改，可省略部署名称在终端选择。未指定的配置保留；`--clear-reload` 清除命令且与 `--reload-cmd` 互斥。提供目标参数时整体替换目的路径集合，未提供的产物不再发布；它不删除原目标文件。配置变化通常清空执行检查点并返回configured；原Reloading/ReloadUncertain及generation必须保留，直到显式部署得到确定结果，仅保存，不发布或reload；下一次显式run或续期应用修改。

存储层在跨证书配置锁和证书租约下拒绝重复/冲突目标（含目录展开、父目录链接及..别名），并禁止覆盖托管账户、证书和控制文件；每次执行重新检查。某个目标打开/发布/reload失败后继续其他目标，单次及批量报告退出非零。打开前失败不会篡改历史成功检查点：本次列表显示execution failed，JSON保留saved status并另附execution_error；仅list仍展示保存状态。自动部署库存读取失败也报告错误，不将空结果当成功。

`cert deploy list [CERT_NAME]` 查看状态；`cert deploy run [CERT_NAME]` 部署全部绑定，`cert deploy run CERT_NAME -n DEPLOY_NAME` 只部署一个，也用于检查服务后显式重试失败/不确定结果。`cert deploy remove CERT_NAME -n DEPLOY_NAME` 只删除绑定，不删除已发布文件，成功只输出 `[DONE] Deployment 'DEPLOY_NAME' removed.`；JSON 返回 status=removed、certificate、deployment，不列剩余绑定。

除 `cert deploy show CERT_NAME DEPLOY_NAME` 明确允许两个位置参数外，每个命令最多一个业务位置参数。终端省略 CERT_NAME 时选择现有证书；run 缺 -n 执行全部，remove/update 缺 -n 可交互选择，非交互必须给 -n。`--data-dir`/`--json` 位于具体子命令；删除旧操作选项和第二个位置参数，不保留别名。未配置权限时采用平台默认策略，已保存reload命令继续生效。


`cert deploy show [CERT_NAME] [DEPLOY_NAME]` 只读展示完整绑定配置及保存的执行状态：目录模式展开四个文件路径，精确路径模式标出各配置项及未配置项；包含实际 reload argv、单次超时、额外重试次数、最近世代/状态/次数/错误。不会读取证书私钥内容、发布文件、执行reload或访问CA；已吊销或没有当前版本的绑定仍可检查。与 list 的摘要不同，show 是明确查看配置的入口，会显示配置中的 reload 命令和参数。人类输出使用公共 field/颜色，JSON 输出 certificate、deployment完整配置与observation=saved local state。

裸 show 在终端先选择证书再选择部署；只给CERT_NAME时选择部署，即使只有一个绑定也会询问；脚本/JSON必须同时给两个名字，不猜测。show 不增加 -n 别名，第三个位置参数/发布选项/--verify 拒绝。非空 list 底部以 Tips 指向 `cert deploy show CERT_NAME DEPLOY_NAME`；remove 仍只有简短成功确认。

## 展示与退出

人类输出由命令级 `common/session::OutputSession` 管理 stdout/stderr、交互/进度状态和一次最终写入；克隆会话共享状态。`common/output::MessageKind` 统一标签与样式，time/log/table/terminal 负责具体呈现。执行层返回 `CommandReport`，渲染层接收显式 `Format`，不探测终端或写流；main 根据报告决定退出码并完成唯一一次输出。进度、确认上下文和 tracing 写 stderr，最终报告写 stdout，执行错误写 stderr。只有实际发生人类输出/交互才在最终结果前分隔一行；写入失败不尝试追加第二份 JSON。

时间为 YYYY-MM-DD HH:MM:SS UTC；JSON/TOML 保存 RFC3339 原精度。stdout/stderr 分别依据 TTY、NO_COLOR、TERM=dumb 决定配色，提示与日志使用 stderr 配色。JSON 禁用交互、人类进度和 tracing；批量及账户列表部分失败保留一份结构化报告并退出非零。

0 表示命令成功执行；cert issue 的 action_required 同样为 0，脚本必须检查 status，不能将其误认为 completed。一般错误为 1，Clap 解析错误沿用 2，交互取消为 130。远端查询失败不标为 verified。

续期计划、ARI 查询/重试与吊销状态契约见 [证书生命周期](certificate-lifecycle.md)。`daemon run-once`执行一个非交互维护周期，`daemon run`在前台持续运行；`webroot`、`standalone`、`tls_alpn`、`dns_provider`和`dns_persist`自动准入；`dns_persist`仅免确认复用前任相同记录，新材料仍返回待办，人工方法报告为跳过。常驻周期默认间隔60秒，可由`config.daemon_interval`或`--interval`覆盖（1–86400秒）。同一data-dir只允许一个常驻daemon，Unix支持Ctrl-C/SIGTERM协作退出；Windows使用Ctrl-C。人类日志沿用签发的带时间戳级别格式，常驻`--json`为JSON Lines，`run-once --json`仍为单份JSON。`run-once`仍可由cron触发。

cert show 的核验按资源区分：JSON 使用 ca_query.order_refreshed / authorizations_refreshed，吊销依据使用 revocation_source，不用整条记录 verified/source。人类输出为 CA query 与 Revocation source，不暗示此次执行已检查 OCSP/CRL。account show 同样使用 CA query，JSON 为 ca_query.account_refreshed；不将本地密钥、联系人或停用意图标为本次远端核验结果。

证书密钥和吊销原因共用库/协议枚举产生 CLI 选项；支持算法与 RFC 原因码、CA 可拒绝边界见生命周期契约。账户 register/rotate-key 同样支持 -k/--key-type，但独立于证书选项；普通账户操作沿用已保存密钥。

--now只在cert renew提前执行，不隐含--yes。cert renew -k/--key-type 允许显式更换证书密钥算法：与当前 in_use 算法不同时等同 --now，不等续期时间立即生成新世代；cert.toml 的算法只在该世代晋升为 in_use 时（与 in_use 同一次写入）更新，CA 拒绝时保持原算法；相同算法按普通到期判断，带 --now 时提前。两者都走同一续期准入：未确认吊销、CA Retry-After 和结果未知的上次尝试仍拒绝。上述两条规则由库的 `renewal::admission::evaluate` 判定（换算法即提前请求，由它与失败退避检查点共用的同一个有效时机判定），存储只传入请求的算法；存在不同算法的未完成续期时以 KeyAlgorithmConflict 拒绝且不计为续期失败（不写 renewal_retry）；同算法未完成续期则恢复它。--all 不接受 -k。DNS跳过及force参数已移除，无别名；issue/renew共享RunArgs，其余定义（域名、账户、验证实现）不允许覆盖。账户list JSON按ca_query记录查询证据，remove只描述本次CA请求。

批量入口为 cert renew --all，与NAME/--name互斥；顺序检查托管身份，not_due/待办/跳过/完成/失败分开计数，单项失败继续，Ctrl-C停止整个批次。批量不弹TXT确认，首次新TXT仍yield。JSON一次输出完整汇总：失败退出1，取消130，待办无失败退出0；不会再追加第二份错误JSON。细节见生命周期契约。

cert issue --resume缺省名称在终端选择未完成申请，显示名称/SAN摘要/UTC时间/状态；脚本提供名称或完整operation ID，不猜最新。完成版本不参与签发恢复选择，DNS预检仅建议，JSON不输出人类日志。

新建 cert issue 在终端补全缺失域名、验证方式、方法配置：域名输入后选择 manual_dns/dns_persist/dns_provider/manual_http/webroot/standalone/tls_alpn，webroot 询问现有目录，standalone/TLS-ALPN 询问带默认值的监听地址。通配符菜单提供 manual_dns、dns_persist 与 dns_provider，显式 webroot/listen 参数约束可选方式，冲突参数直接拒绝。显式参数跳过对应询问；无效输入原地重试，取消在账户/配置/密钥/网络副作用前返回。脚本/JSON必须 -c 与 -d，webroot 必须 -w；listener 仍可使用默认80/443。--yes不默认选择验证方式，也不跳过输入。resume与challenge互斥，renew不暴露challenge覆盖，均沿用已保存方式。--yes在issue/renew中自动接受所有操作确认，并非manual_dns专用开关；独立ToS仍要求--accept-terms，名称选择/输入不属于肯定确认。

仅在实际存在证书前台进度时与最终结果之间留一空行；无进度的全未到期批次及单次not_due不加开头空行（JSON不加分隔）；批量标题/计数使用INFO/WARN/ERROR标签，表格复用公共对齐和Style，待办/取消黄色、失败红色、完成绿色、未到期青色。

批量结果表使用 NAME / STATUS / NEXT RENEWAL (UTC)，未到期或本次完成续期的记录显示下次续期时间；待办、失败、跳过和取消不猜测时间，具体说明放在表后。批量不输出重复计划表或逐项Checking日志；有续期/恢复工作时只先报告任务数和未到期数，实际事务持锁复核。仅实际执行项输出进度和Using CA；全未到期时只保留结果表及检查数量总结，其他汇总只展示非零计数。JSON完整计数不变。

每个命令的 `CommandContext` 持有一个惰性 `HttpPool`，批量续期和账户逐项查询共用它；纯本地命令不构造 HTTP 客户端。`AcmeClient` 自己保留池句柄，调用操作无需额外传池。User-Agent 和请求总期限逐请求设置，不改变池或其他账户；CA directory 和 Replay-Nonce 仍归各自 ACME 客户端。共享池不保证代理/服务器始终保留 TCP 连接。


## 账户密钥算法与帮助入口

账户与证书共用 `crypto::key_algorithm::KeyAlgorithm` 和 CLI 解析器，分别选择自己的密钥。`account register -k/--key-type` 接受 ecdsa-p256、ecdsa-p384、ecdsa-p521、ed25519、rsa-2048、rsa-3072、rsa-4096、rsa-8192；新账户缺省 P-256，已有身份缺省沿用，显式不同类型拒绝复用。`account rotate-key -k` 选择新钥；不指定时新轮换沿用原类型，恢复时沿用已暂存的新钥，显式冲突拒绝且不改文件。recover/show/list 等命令不接受算法覆盖。账户 TOML 必须保存实际 `key_algorithm`，加载按真实 PKCS#8/指纹交叉检查；未发布格式直接更新，不读旧格式或增加迁移。

`-h`、`--help`、`help <command>` 共用 common/help 的产品版本、宽度和配色。不增加参数改写：`account help rotate-key` 与 `account rotate-key --help` 为标准入口，`account rotate-key help` 中的 help 仍是账户名。帮助不读取配置、不初始化 HTTP、不生成密钥。


## 意外 panic

仅可执行入口安装 Forge panic alpha.2，使用已解析的数据根；不额外增加 CLI 参数。panic 诊断写 stderr，JSON 沿用单个 `{error:{message,hint}}` 对象，进程退出1；已完成输出不追加第二文档。提示含私有报告位置或不可用原因的安全指引，不包含原始 panic、私钥/凭据或回溯。crash.log 仅 panic 时产生，0600、追加、上限1MiB，原始 Message 移除；不改变已保存申请和密钥，不自动重试远端操作。help/version 与正常执行不创建 crash.log。


## 方法驱动签发及相似请求

新申请显式 -c 或交互选择 manual_dns/dns_persist/dns_provider/manual_http/webroot/standalone/tls_alpn，协议方法由ACME的ChallengeKind决定；webroot要求-w/--webroot PATH或终端输入目录，manual方式不能带此参数。HTTP不接受通配符。resume/renew不允许修改保存的验证实现、协议方法或规范绝对webroot路径。HTTP manual首次脚本先输出URL/path/content待办，显式resume --yes确认已部署；webroot自动发布，不因JSON/批量模式额外要求人工确认。方法、实现配置及类型化材料是当前未发布格式，无旧格式读取/迁移。

本地DNS预检固定限5秒，仅建议：不存在TXT、系统解析器失败和查询超时均WARN后继续CA。用户取消/整体deadline仍终止。DNS skip/force参数已删除，无别名。`--yes`只接受操作确认，不补填验证方式、名称或条款；恢复人工材料才可提交确认。

--if-similar-order 与--resume/--name互斥。新请求没有显式名称时，完整定义匹配库返回的未完成候选；终端默认选择恢复或新建。脚本不带该参数且存在匹配则失败并输出精确恢复命令；带该参数时唯一匹配恢复、零匹配新建、多匹配失败。--yes不承担目标选择。创建已提交而缺少订单URL的记录也是候选，避免静默重复；选中后库仍返回CreationUncertain而不重发newOrder。已过期、invalid及明确CSR拒绝不自动恢复。

Creating ACME order日志同时带实现ID和协议名；创建密钥/CSR日志带托管名称。列表纯文本对齐后着色，至少保留两列空格，恢复命令保留可直接复制的空格。


## Debug诊断

--debug是跨命令诊断选项，可放根命令或具体子命令后。它只打开产品target的安全DEBUG事件，时间/配色/转义复用common/log和输出会话。显示不含载荷的 `lifecycle` 阶段名、请求类别、HTTP状态/耗时及有限nonce重试序号；不记录私钥、CSR/JWS正文、响应正文、nonce值或带凭据的原始URL。JSON模式仍关闭人类诊断并只输出一份结果/错误；需要详细人类诊断时去掉--json。未传--debug时保留RUST_LOG环境过滤机制。

```sh
aster-acme cert issue --resume <NAME> --yes --debug
```

缺少Location且已记录newOrder意图时，在访问CA directory前由库的check_recovery判断CreationUncertain；不会在公开输出里重复给出无效的“不断resume”建议。Debug无法补回先前已丢失的Location，用户需保留材料并检查后显式决定是否新建独立请求。


--max-polls适用于issue/renew，默认30、范围1–1000，每次调用/每份证书独立计数，只计算订单轮询轮次（其内可有必要授权查询），不计算directory/nonce/挑战通知/finalize。每轮显示(n/limit)，等待注明持久化期限来自Retry-After还是local polling interval；不缩短CA规定的等待，Retry-After 为 0 或已过期时仍使用 100ms 最小延迟防止忙循环，这段本地等待不算 CA 的续期限制。达到上限返回PollLimit并保留全部检查点，下次resume重新计数且不新下单。有效授权不重复查询。HTTP预检使用共享池，固定最多5秒、8192字节、最多跟随10次HTTP/HTTPS重定向（TLS证书仍校验）；缺失/错误/超时只WARN继续CA，取消/整体deadline仍停止。


## 三种独立执行限制

| CLI参数 | config.toml字段 | 内置默认 | 范围/含义 |
| --- | --- | --- | --- |
| --request-timeout | request_timeout | 30秒 | 1–300秒；单个HTTP请求连接到响应读取 |
| --operation-timeout | operation_timeout | 600秒 | 1–86400秒；单次证书签发/恢复执行预算，包含CA发现、确认、轮询及自动部署 |
| --max-polls | max_polls | 30轮 | 1–1000；每份证书每次调用的订单轮询次数 |

优先级统一为显式CLI > 配置 > 内置。CLI不写回这些单次覆盖，配置缺省可用内置默认；生成模板写明三项用途。批量续期为每份证书独立应用预算，Retry-After仍限制下次查询，不被轮数覆盖。未发布：timeout配置字段、--timeout及--wait-timeout删除，无兼容别名/自动迁移；已有timeout需由用户改成request_timeout。operation预算目前围绕实际签发执行，不包含进入执行前的账户/证书目标选择。

每轮实际等待均显示来源，取消等待日志节流以免隐藏来源变化。Retry-After未返回或无法解析时使用local polling interval；debug显示响应中解析后的retry_after和调度间隔。HTTP-01从HTTP80入口可按CA策略跳转HTTPS；本地预检最多10次跳转，共享原有时间/内容上限，仍验证HTTPS证书。CA可能采用不同证书校验策略，预检失败仍只是建议。ACME签名请求的禁跳转规则不受影响。

本地轮询默认5秒；config的`poll_interval`或`--poll-interval <SECONDS>`可覆盖（1–300秒），CLI > 配置 > 内置。有效CA Retry-After仍优先；适用于issue/resume及每份证书renew（含--all），配置缺省不写回也能使用5秒。

Webroot自动化输出：INFO逐项记录实际写入、复用、借用和清理的绝对文件路径；DEBUG展示规范webroot、公开URL和HTTP路径映射，提示服务器对/.well-known/acme-challenge/禁用认证/应用重写，HTTP80入口须可达且可按CA策略跳转HTTPS。只在成功发生文件效果后记录对应动作，用户已有/替换文件不报为已删除。

订单invalid是终态，保留供show/--verify检查，不进入恢复选择，显式resume也在CA发现前拒绝。查询首次发现invalid时保存订单，再按需读取授权challenge的problem补全细节，不重发验证。公开诊断显示类型、说明及标识符子问题，不把HTTP200资源error伪装成HTTP400；无problem明确说明未提供。

Webroot在成功签发或已保存CA明确invalid订单后清理本次拥有且内容/身份未变的验证文件及所有权凭据；复用同一cleanup入口。借用、用户替换或修改的文件不删除，站点目录、订单、密钥和CSR保留；修改/权限/保存失败保留待清理的发布状态，仍以原始CA problem报告终态。取消、超时、轮询上限及不确定远端结果不触发失败清理；manual实现不自动删文件或DNS记录。既往已记录invalid的申请仍拒绝签发恢复，不以该改动隐式执行用户旧数据清理。

## HTTP standalone and TLS-ALPN

`cert issue -c standalone -d example.com`临时监听`0.0.0.0:80`，`cert issue -c tls_alpn -d example.com`临时监听`0.0.0.0:443`，均无需人工确认或现有Web服务器。仅新申请接受`--listen-address IP:PORT`（非零端口、支持显式IPv6，例如`[::]:80`），与其他验证实现或--webroot组合报错；配置保存后恢复/续期不可覆盖。TLS-ALPN仅按匹配SNI和`acme-tls/1`协商提供RFC 8737挑战证书。公网HTTP-01入口仍是80、TLS-ALPN入口仍是443；自定义本地端口必须自行转发，保留原Host/SNI并处理所有已公布A/AAAA路由。通配地址（`0.0.0.0`或`[::]`）展开为独立的IPv4与IPv6双栈监听，IPv6 socket强制`IPV6_V6ONLY`，两栈均在向CA确认挑战前开始监听；宿主缺少某一地址族时仅跳过该栈，其余绑定失败明确报错。非通配地址按配置原样监听。端口占用/权限不足保留申请并明确报错，不停止其他服务或提权。

INFO显示实际监听启动/停止，DEBUG提示转发要求；建议性公网HTTP预检保持限时非阻塞。成功、invalid、取消、总期限和轮询上限均关闭监听并回收连接；恢复重建原挑战响应但不重复ack。单次监听最多64个活动连接，每连接最多5秒，HTTP响应只提供已保存域名/路径的GET、不写文件；TLS listener只提供保存的挑战证书。服务仅存活于当前调用，所有终态关闭监听和连接。

RFC错误证据与恢复：newOrder完整错误响应保存 `lifecycle.failure`（实际status、problem、绝对retry_at），不伪造Order invalid；创建拒绝/408或429延后/5xx未确认均不进入无URL恢复候选，不重发newOrder。finalize 的 408/429 保存 `lifecycle.state = "finalize_deferred"`，先按 Retry-After 等待并查询，只在订单再次 ready 时重发同一 CSR；其余明确的 badCSR 拒绝按实际 4xx 状态保存；orderNotReady明确拒绝后先查询订单，只有再次ready才提交相同CSR，轮询预算仍约束。授权invalid/deactivated/expired/revoked及选中challenge invalid保留具体problem并拒绝恢复，已valid订单仍可下载。具体RFC映射与未覆盖能力见[错误状态核对](rfc-reference.md)。`cert show/issue/renew --json` 中签发记录以 `lifecycle.state` 区分阶段；`creation_failed` 和 `csr_rejected` 使用 `lifecycle.failure`。授权的 `publication.state` 标记发布阶段，`cleaned` 可保留回执；`renewal_retry.blocked_reason` 使用下划线枚举值。`cert list` 通过 `status(now)` 判定错误标签，不从 Problem 类型重判。

## 证书链选择（RFC 8555 §7.4.2）

默认链验证通过后，只有需要发现候选时才解析响应 `Link; rel="alternate"` 并逐条 POST-as-GET。忽略无效、重复及自引用 URL，超过 8 条不同的可用链接则失败。每个候选须与默认链共用同一张叶子证书，并通过 SAN、公钥、有效期及相邻签名检查。

`--chain CHAIN` 仅约束当前 operation；`--preferred-chain CHAIN` 还会把链顶名称写入 certificate definition，作为后续续期的软偏好；两者都按链顶 RFC 4514 DN 大小写不敏感精确匹配，CN 相等兜底。软偏好会发现并核对完整候选集，仅在名称唯一时继续跟随；名称缺失或歧义时保留证书定义并使用 CA 默认链，输出 warning。一次性 `--chain` 无命中或歧义时返回 `ChainUnavailable`，证书保持已签发且可用 `cert issue --resume NAME --chain CHAIN` 重入，不重新下单。`--default-chain` 本次直接接受 CA 默认且不改变既有软偏好。交互先选本次链：预选的首项 `Follow CA default` 只表示跟随 CA 当次默认，不改变既有偏好、不询问保存；后续独立显示全部具体链及顶证书指纹，当前默认链标注 `[current CA default]`。选择任意具体链（包括当前默认链）后，再以默认否确认是否保存为软偏好；No 仅约束本次，Yes 保存链名而非固定证书指纹。只有一条有效链时也提供策略项与具体链项。Esc 取消并保留可恢复 operation。新申请没有链参数且没有已保存链选择时，交互可选候选，非交互使用 CA 默认；`cert issue --resume` 未指定链参数时沿用该 operation 已保存的链选择。`cert renew` 和 daemon 沿用软偏好但在缺失或歧义时回退 CA 默认。世代记录实际发布链的链顶 DN 和 SHA-256 指纹；候选 URL 不落盘。

链软偏好回退原因随世代持久化，并在单次、批量续期和 daemon 的最终 JSON 内通过 `operation.chain_fallback` 暴露：`requested` 为偏好名称，`reason` 为 `unavailable` 或 `ambiguous`；实际使用链的 DN/指纹仍在 `operation.selected_chain`。未回退时省略 `chain_fallback`。JSON 模式继续禁止额外的人类日志或事件文档。

## 查询筛选与写入边界

所有库存查询均为本地快照，无 HTTP 或私钥加载。账户列表用 AccountQuery（默认全部）；既有账户交互按显式 CA/usable 或 core operation 资格过滤（Update/Deactivate/RotateKey，未确认轮换仍可恢复），注册为了检查名称占用保留全部本地名称。明确名称的账户操作直接读取该身份。

| 证书入口 | 查询范围 |
| --- | --- |
| list | name 可选，Managed 投影；--history 为 All |
| show | name/operation 可选，默认 CurrentOrUnfinished；历史/精确 operation 为 All |
| issue --resume | name/operation 可选，unfinished + resumable；无候选时明确名称可再读原始错误供诊断 |
| issue 相似申请 | unfinished + 完整域名/账户/CA/密钥/solver 定义匹配及显式 now |
| renew | 单次 name 可选 + in_use；--all 为 Managed，缺当前版本仍记录 skipped |
| revoke | name/operation 可选，只选择 completed 版本 |
| remove | name/operation 可选；history 为超出 --keep 的非当前 completed 且不含仍被引用的版本，revoked 为已确认吊销，all 为 Managed；删除 scope 持锁后重新计算 |
| deploy | name 可选 + in_use + completed + 无吊销意图；添加/执行时持锁复核 |

查询不代替执行前资格验证；storage 不接受 SQL 字符串或 CLI 交互策略。默认投影先确定版本，再按状态筛选，避免被条件过滤后意外选回旧证书。

## 交互覆盖核对

| 命令 | 当前交互入口 | 仍需显式指定的部分 |
| --- | --- | --- |
| account register | 新建/继续、账户名、CA、联系人、条款、未来条款更新授权和复用确认 | EAB、密钥算法等高级选项 |
| account show/switch/recover | 缺名称选择已有账户 | verify 等查询/行为开关 |
| account update/rotate-key/remove --deactivate | 账户选择、联系人/profile/条款授权输入或操作确认 | key-type 等可选参数使用默认/显式值 |
| cert issue | 缺域名输入、验证方式选择、webroot目录或standalone/TLS-ALPN监听地址输入；相似申请选择、人工发布确认；跟随默认或具体链选择（含单链）和软偏好确认 | 脚本须-c，至少提供一个-d或--ip，并提供验证方式所需目录或监听地址；链选择用 --chain / --preferred-chain / --default-chain |
| cert issue --resume | 缺名称选未完成申请，多版本选择 | 脚本必须精确指明歧义目标 |
| cert show/revoke/remove/renew | 缺名称选证书，必要时选版本；危险操作确认 | revoke reason、renew --now 等行为选项 |
| cert deploy add | 选证书、名称建议可确认/修改、输入现有目录、可选 reload；脚本缺省部署名自动生成 | 五种精确文件路径只能显式传入 |
| cert deploy run/list/remove | 选证书；remove 缺名可选绑定；run 缺名默认全部 | 部署名仅通过 -n/--name 或既定交互/默认行为 |
| account list、cert list、version、help、cert renew --all | 直接输出/按既定范围执行，无需选择 | 不添加无意义的输入流程 |

顶层及 account/cert/deploy 命令组仍需显式选择子命令，不提供动作菜单；JSON/非TTY按设计完全不交互。除了 deploy show 的证书/部署名两个位置参数，其余业务命令最多一个位置参数，由解析测试递归验证；子命令路径和选项值不计为业务位置参数。

构建标识的dirty仅描述Git已跟踪文件修改，不包含未跟踪文件；归档构建不会借用父目录仓库revision。Windows存储成功不承诺掉电后的rename目录项持久性，进程重启恢复与断电恢复分开。

`cert deploy show`是操作者显式查看本地配置的入口，按请求展示保存的reload命令与参数；与普通列表、执行摘要不输出argv的边界不同。调用方应按敏感配置保护其输出，工具不按参数名猜测和破坏原始配置。

CAA建议性检查：issue/renew在首次newOrder前按directory的meta.caaIdentities核对所有域名及通配符；多个CA身份任选匹配，不要求全部配置。各域名按RFC8659取首个非空有效CAA集合，不混合各层记录；检查issue/issuewild及RFC8657参数。CAA阶段全部域名共用5秒预算，DNS失败、不匹配、未知属性和超时均只提示并继续；没有caaIdentities时无法判断且不猜测身份。CAA结果仅明确匹配或无适用限制使用INFO，未匹配、未知、不可用、失败、超时和未检查均使用WARN；等级不改变建议性语义。恢复已有订单不重查，不修改DNS或保存请求状态。取消／整体deadline仍停止。TXT与HTTP预检移至同一precheck层，但在挑战发布后执行，不提前读取尚不存在的材料。

预检为编译期可选能力：CLI的默认precheck feature启用CAA/TXT/HTTP建议性观察，`--no-default-features`构建不调用这些预检，仍保留CA正式验证与正常签发。嵌入者直接使用库的feature-gated Runner与检查器，不需要CLI，也不会由IssueService隐式增加DNS/HTTP观察请求。

`cert remove NAME --failed`清理该名称下明确失败且不可恢复的未签发申请；终端省略NAME时只从失败候选中选择，非交互必须给出名称。creation明确4xx拒绝（排除408/429）、固定CSR被拒、order/authorization终态和确认没有待定 finalize 的过期订单可匹配；已签发、in_use、可恢复以及远端结果未知的申请保留。筛选由IssueRecord规则与storage查询提供，执行持锁重验；需确认或--yes，不访问CA，也不自动删除DNS/webroot材料或部署副本。

人工验证确认由独立crossterm读取线程执行，复用inquire的y/yes与n/no解析、默认否，支持可见输入、退格/删除及光标编辑。线程以最多50ms间隔轮询操作期限、取消和shutdown；终端空闲时无需按键也会结束。Esc/Ctrl-C取消执行，deadline或shutdown不冒充用户取消。读取线程自行恢复raw mode后再被join，终端IO/恢复失败不报告确认成功；其他普通CLI交互仍使用inquire。


## 吊销签名身份

```sh
# 默认使用保存的签发账户
aster-acme cert revoke web --reason superseded --yes
# 使用所选世代的证书私钥；不需要原ACME账户
aster-acme cert revoke web --sign-with certificate-key --reason key-compromise --yes
# 历史版本沿用精确世代选择
aster-acme cert revoke web --operation OPERATION_ID --sign-with certificate-key --yes
```

`--sign-with`默认account，证书密钥模式不会因为失败而自动切回账户。确认显示实际证书名称/operation、CA、原因、签名方式和DER指纹；脚本/JSON仍需--yes，终端默认否。`--operation-timeout`覆盖config.operation_timeout或600秒缺省，`--request-timeout`只限制单次HTTP。两种模式都保留本地文件及部署副本，不自动reload。证书密钥模式使用托管世代的private-key.pk8，不接受任意文件输入；不读取账户目录、CSR或材料manifest。成功JSON在operation.revocation保留signer及certificate_sha256，pending/错误不会显示成功。完整语义见[生命周期](certificate-lifecycle.md#吊销)。

## DNS Provider 命令

`provider backends/add/list/show/update/remove/cleanup`管理独立的`providers/<name>.toml`。终端中的 add 缺名称/exec 时补输入，show/cleanup/remove 缺名称时选择已有 Profile；remove 默认否确认，--yes 不代替目标选择。update 缺名称时选择 Profile，未带变更参数时进入编辑菜单；草稿支持 executable、逐项增删 argv/zone 和明确清空，最后保存；子菜单可返回，Esc 退一级保留草稿，Ctrl-C/主菜单取消不写入；锁内完整快照比较阻止覆盖并发修改。已带变更参数时沿用直接执行。JSON/非TTY要求完整参数（update 必须提供变更）。list 复用 account/cert 的紧凑表格和颜色，show 展示脱敏明细及 Profile TOML 路径。`add NAME --exec PATH [--allow-zone ZONE]`接受重复`--arg`和`--allow-zone`；`update NAME`仅修改明确提供的executable/args/zone（`--clear-args`清空argv，`--clear-zones`恢复不限制发布域），非TTY/JSON必须至少有一个变更，终端无变更参数时进入编辑菜单。省略zone或配置空列表默认允许任意合法发布域，非空列表才限制最终TXT owner。custom值通过私有TOML文件编辑，不接受明文secret CLI参数；所有展示全量隐藏custom对象。

`cert issue -c dns_provider --provider NAME`选择并保存profile ID/schema；终端缺 --provider 时选择已有 Profile；`--provider`只用于新建DNS provider申请，恢复/续期沿用保存引用，不允许覆盖。DNS provider与webroot/listen-address互斥。Profile更新持排他registry租约，并影响后续调用；移除事务复核证书引用，非TTY删除须`--yes`。`provider cleanup NAME`仅处理该profile对应的终态待清理申请，无CA/账户密钥依赖，部分失败保留逐项报告和失败退出码。其余范围及配置样例见[DNS Provider](dns-providers.md)。

后端发现使用 `provider backends [--json]`。内置 Profile 使用 `provider add NAME --backend ID`，终端按描述符输入字段，敏感字段隐藏；自动化使用私有 TOML `--settings-file PATH`，update 同样支持原子替换。`--exec` 选择外部 ADPP 后端。list 展示 backend ID；show 隐藏全部 custom，并只在存在时展示 executable。证书定义保存后端 ID、配置版本和非秘密 binding，恢复/续期/清理拒绝范围替换；详见[后端契约](design/dns-backends.md)。
