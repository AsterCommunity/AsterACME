# 账户协议测试与 staging 验收

## 规范依据

账户实现对照 RFC 8555 §6.2（flattened JWS 与 jwk/kid 互斥）、§6.3（空 payload 的 POST-as-GET）、§6.4（精确 URL）、§6.5（nonce）、§6.6–6.7（限流及 problem）、§7.1.1–7.1.2（directory/账户）、§7.2（newNonce）、§7.3–7.3.4（创建、找回、条款变化和 EAB）。签名格式遵守 RFC 7515、RFC 7518 ES256 R||S 与 RFC 7638 canonical JWK thumbprint。

条款变化对应 §7.3.3，EAB 对应 §7.3.4。账户更新、密钥轮换和停用分别对应 §7.3.2、§7.3.5 和 §7.3.6；下方历史分轮记录保留各自当时的验收范围。

## 本地测试

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
python3 scripts/check-workspace-deps.py
```

本地 mock 使用实际 HTTP 请求、签名构造和验证，覆盖：

- PKCS#8 往返、错误密钥、JWK thumbprint、原始 ES256 签名及篡改拒绝。
- jwk/kid 互斥、精确签名 URL、POST-as-GET 空 payload、HS256 EAB 签名与响应确认。
- 显式条款、EAB 必需、联系人 URI 边界及输入上限。
- 自动接受条款更新的授权边界：精确 URL 变化、已授权隐式 ensure、未授权 `TermsRequired`、无 ToS、旧 TOML 缺字段默认关闭，以及 CLI 交互默认拒绝/显式同意和 JSON/`--yes` 不隐含授权。`account update` 入口另行覆盖：互斥解析、开启/撤销、不可达失败关闭、无条款开启、零 CA 账户请求与 ensure 放行/阻塞。
- 新账户先持久化 intent、只读找回、CA 明确 not-found 才注册、注册响应丢失后的恢复。
- 请求超时、任务取消保留 pending；坏 nonce 使用错误响应的新值重签且有次数上限。
- 8 个并发请求的 nonce 唯一性、签名有效性；非法/重复 nonce 拒绝。
- 429/503/未知 problem、Retry-After、非 JSON、响应超限和禁止自动重定向。
- CA/账户名称隔离、重启加载、锁等待/超时/释放、损坏/丢失密钥拒绝、schema/尺寸/权限及链接边界。

测试不是所有故障的穷尽证明。当前没有断电文件系统故障注入、跨主机分布式锁测试或 Windows ACL 验收。常规 CI 不调用公网 CA。

## Let's Encrypt staging

官方说明：[测试环境](https://letsencrypt.org/zh-cn/docs/staging-environment/)。Directory：`https://acme-staging-v02.api.letsencrypt.org/directory`。Staging 和生产账户独立；只使用独立测试数据目录，不安装 staging 根证书到系统信任库。

2026-11-10，在用户明确接受当前 directory 返回的条款后，最终文件实现通过下列独立 CLI 进程验收：

| 操作 | 结果 |
| --- | --- |
| account register + 明确接受条款（当时使用 URL 参数；当前为 `--accept-terms`） | valid，创建测试账户 |
| account recover | 同一 URL，recovered=true |
| account show（当时默认联网；现在需 `--verify`） | 同一 URL，valid，recovered=false |
| 再次 account register（无新 consent） | 查询已注册身份，同一 URL，未新建 |

最终账户 URL：`https://acme-staging-v02.api.letsencrypt.org/acme/acct/368234863`。测试目录：`/private/tmp/asteracme-staging-account-20261110`；其中私钥不进入仓库。临时目录可能被系统清理，不作为长期账户备份。早期测试身份文件消失后只读恢复正确报错；最终使用新测试身份重新验收。

本次不申请证书，不验证 DNS/HTTP challenge，不验证生产 CA，不验证真实 CA 的 EAB（EAB 的本地 mock 与 Pebble 阶段 1 层分别覆盖）。账户协议交互另由 Pebble 端到端层覆盖注册、badNonce 拒绝、EAB 缺/有效/无效凭证与 `keyChange` 换钥路径（见[签发测试](issuance-testing.md#pebble-阶段-1-协议面与续期场景2026-12-25)）；真实 staging 交互、本地故障模拟与 Pebble 层是三层独立证据。

CLI 新参数另以原有 staging 账户完成 `account show --user-agent`（当时默认联网；现在需 `--verify`） 和本地 `account switch default` 验收，未创建新账户。当前本地测试共 59 项，新增默认目录、选择持久化/竞争/超时/损坏、条款变更和 User-Agent 传输覆盖；CLI 进程检查验证缺失密钥时的可操作文本、JSON stderr 和退出码。

配置自动初始化增加并发首写一致性、既有注释/格式及损坏配置不覆盖、显式配置路径、64 KiB 边界、链接拒绝与初始化锁超时测试；当前共 63 项本地测试。CLI 进程验收另确认 `--help` 不落盘，缺失密钥时仍完成首次配置初始化，重复调用保留用户注释。此项不需要新增真实 CA 账户。

CLI 组织调整后增加 show-only 的 `--verify` 解析、key-only/pending/registered 全部本地阶段零连接且不改写元数据、显式验证发起连接且失败保留密钥、16 个并发首次密钥初始化复用同一身份等回归测试。TOML 覆盖 pending 可选字段和 registered 完整记录往返、损坏/未知版本/超限。当前共 67 项测试。

2026-11-10，复用上述 staging 账户私钥，通过独立 CLI 进程验收 `recover`（valid，重新生成 TOML 元数据）、默认 `show`（source=local、verified=false、status=null、local_state=registered）、`show --verify`（source=remote、verified=true、valid）和 `switch default`。账户及选择文件均由独立 TOML 解析器确认 version=1，没有读取或迁移旧 JSON，没有新建远端账户。

目录收拢后，新增单账户只有一个子目录且私钥/元数据共置、名称索引损坏/未知版本/超限/丢失、有效 DER 被替换但指纹不符的拒绝测试。邮箱增加 CLI/配置优先级、plain/mailto 一致性、数量/长度/注入边界测试。当前共 72 项测试；旧 staging 目录属于先前布局，未迁移，不作为新布局验收证据。

当前具名布局为 `accounts/<name>/`，默认账户改为配置内持久化，无旧格式迁移。新测试覆盖根版本与 config/account 表、托管注释及空行、配置并发定点编辑/未知版本拒绝、统一 TOML 锁超时与失败不改写、注册网络失败前保存显式邮箱、CA contact 省略/空/非空三种响应与本地输入分离、switch 更新配置且遵循账户绑定 CA。当前测试总数见最终运行输出；历史 staging 记录不代表新布局实测。

注册复用确认增加交互默认否/确认/取消、JSON 和非终端不提示、显式 --yes、已有 pending 身份拒绝时文件不变且零连接、确认后才尝试 HTTP 的测试。独立 CLI 进程验证 JSON 错误、退出码、无 stdout 泄漏及三个本地文件字节不变。当前共 76 项测试；本轮未调用公网 CA，也未自动操作真实用户终端。

交互式注册增加可注入提示接口的邮箱跳过/输入/非法值/取消，以及条款当前 URL、旧 URL、缺失条款、显式同意、默认拒绝、JSON/非交互不提示的测试。当前共 78 项测试。实际 PTY 子进程对 staging directory GET 验收：跳过邮箱、显示当前条款 URL、拒绝后退出 130，pending 密钥保留且未保存 accepted_terms_url；本轮不创建远端账户。

参数和配置本轮收敛：所有命令按 Local/Target/Network/Register 参数组组合，无关参数由 Clap 直接拒绝；show 的网络参数要求 --verify。仅 --data-dir 定位，移除 --config 和配置 data_dir，配置验证非法名称/版本/超时/URL/邮箱、CA 选择互斥。--ca 内置 letsencrypt/zerossl/google，与 --ca-directory 互斥，默认生产 Let's Encrypt；无测试预设，无按 debug/release 切换。测试 CA 必须手动传 --ca-directory。

当前 87 项本地测试通过。实际 PTY 验证 show 选账户后离线呈现、switch 选已注册 fixture 并保存配置、recover 选账户后只访问显式 loopback、register 取消退出 130；没有访问生产 CA 账户端点。生成配置解析与 CLI 二进制扫描确认无内置 staging URL，switch help 无注册/网络选项。公开只读目录验证：Let's Encrypt 与 ZeroSSL 返回 directory，ZeroSSL externalAccountRequired=true；Google directory 沙箱内外均超时，保留官方 URL 预设但不宣称实连通过。

版本命令和帮助顺序：当前共 88 项本地测试。独立进程验证 version 文本/JSON、根帮助 account 在 version 前、register 参数按声明顺序、无 display_order 和 --config；空工作目录运行版本命令不创建文件。独立执行 build-script 验证 revision/time 显式覆盖、SOURCE_DATE_EPOCH=0、非法版本/时间拒绝和无 Git 归档的 unknown 回退。

register 的无名称交互改为先选择新建/继续，默认新建，仅继续时列已有账户；无可用本地账户直接进入新建。回归测试确认新建分支不会显示账户列表、继续分支经过动作选择和账户选择；现有 recover/show/switch 共用的账户列表保持不变。CLI focused tests 与严格 Clippy 通过。

账户 list/deactivate 与协议抽离当前实现：list 离线列举/默认标记/无需密钥/空列表；停用精确 kid+status 签名、已确认重复零 POST、非法身份/缺失 URL/非活跃/意图保存失败零 POST、超时/429/503/坏响应不重放、取消和保存失败保留 pending、401 不推断成功、badNonce 有界重签。CLI JSON/PTY 验证默认拒绝、退出 130、文件字节不变、待对账重复拒绝、confirmed 只读结果。未停用真实 CA 账户。

协议抽离新增 5 项 wire 契约测试，验证字段省略、contact 缺省/空值、身份互斥、EAB 无 nonce、扩展/嵌套 problem、自定义 URL 精确保持；客户端新增 directory 自定义路径与 Location/query 端点签名验收，不假定 /account 路径。当前共 105 项测试。测试 fixture 仍可构造原始 JSON 来独立验证线上边界和非法响应，产品请求/响应和 CLI 输出不使用 json! 拼装。

生产 CA provider/URL 表迁入 protocol，新增 Provider 名称、Serde、URL 和未知值边界测试；CLI 只验证输入适配与冲突规则。当前共 106 项测试。（历史记录，2026-11 命令面重构前）账户命令帮助顺序为 list/show/switch/register/recover/deactivate；重构后为 list/show/default/register/recover/update/rotate-key/remove，历史结论只证明当时形态。

自动化与 CLI 收尾（当前 116 项测试）：单账户 register/recover/show/switch/deactivate/remove 统一位置 NAME 与 --name，冲突/非法名称在解析阶段拒绝。list 的 --verify/HTTP 参数组合、失败后继续、结构化逐项结果与非零退出码有测试；默认列表无需密钥/HTTP，NAME 标记列、Unicode 可见宽度补齐和默认高亮有呈现测试。deactivate 确认详情分行，问题简短；修改类成功摘要、异常状态保留、show/JSON 完整字段均验证。

remove 覆盖取消/无 --yes 不改数据、只删目标/其他账户不变、坏钥可删、锁超时/未知文件/隐藏清理目录碰撞拒绝、符号链接目标不变，以及默认配置条件清理/保留其他选择。独立 CLI/PTY 进程逐命令以 stdin=DEVNULL 或明确终端输入验收，测试地址仅显式 loopback，无真实 CA mutation：list 部分验证失败时仍输出两项结果并退出 1；deactivate 默认否退出 130 且上下文分行；confirmed 重复只读返回单行；remove 的 JSON 结果、私钥/目录删除和默认清理验证通过。workspace 包名/目录改为下划线，可执行文件仍为 aster-acme，旧包名不保留。

时间与显式账户状态机（当前 123 项测试）：core 新增账户注册/停用/选择的纯动作决策，覆盖 pending 对账限制、inactive/unknown 拒绝、confirmed 本地幂等返回和权威观察转换。客户端通过注入 AccountClock 验证 UTC 归一、首次确认不变、成功查询/停用更新时间、403 和本地重复返回不改时间；存储验证 RFC3339 往返、未知值省略及非法日期拒绝；CLI 检查 UTC分钟表格、未知 —、JSON 完整精度。独立 CLI 进程以 loopback 失败注册确认未知时间未伪造，随后读取受控 fixture 验证离线 list/show 不改变文件。未执行真实 CA mutation。

账户更新/轮换与 Forge HTTP（当前 140 项本地测试）：对照 RFC 8555 §7.3.2 和 §7.3.5 原文检查请求字段、精确账户 URL、内层新钥 jwk/无 nonce/kid、外层旧钥 kid/nonce、相同 keyChange URL、200 空 body 成功。新增真实 ES256 内层验签、联系人替换/清空/非法状态与保存失败、非 200/坏响应/超时无自动重放、badNonce 保持相同内层及新钥；文件事务覆盖取消后新钥对账、超时保留双钥、401/403 不推断成功、合法 409 problem 保留旧身份、缺失端点/新钥/同钥拒绝、未确认/改身份提交拒绝，以及 confirmed 部分本地换钥在重启后不发 keyChange 直接完成。注入文件系统每一个断电点、真实硬件签名器与公网 CA 换钥尚未验收。

User-Agent 验证显式注册值写账户 TOML、缺省不写、配置无全局字段、重启继承、本次覆盖不改账户和非法值在持久化前拒绝；loopback HTTP 验证默认/显式 header 传输。HTTP 构造与执行使用固定 Forge rev，协议错误/重定向/超时/badNonce 回归通过。短请求超时测试的 directory fixture 使用独立较长设置，随后重建为被测请求 deadline，避免把并行 setup 延迟误判成 mutation 超时。

本轮 `cargo test --workspace --locked` 默认并发和 `--test-threads=4` 均通过；严格 Clippy、格式、workspace 依赖策略和 diff whitespace 检查通过。`cargo doc --workspace --no-deps --locked` 无 bin/lib 输出目录冲突；CLI bin 禁止 rustdoc，库文档保留。独立 CLI 子进程验证新命令帮助/互斥参数、JSON、无确认时零 mutation、显式 UA 落盘及离线 show；所有数据位于独立临时目录，未修改真实 CA 账户。本轮验证使用独立 CARGO_TARGET_DIR，避免占用用户 target 构建锁。

## 账户多算法与标准帮助入口（2026-11-11）

共享 `crypto::key_algorithm::KeyAlgorithm` 覆盖账户/证书八种选择；账户 JWS 按 RFC 7518/8037 选择 ES256/ES384/ES512/EdDSA/RS256。测试分别检查全部选择的 PKCS#8 往返、算法/位数不匹配、损坏/截断/尾部多余字节、规范 EC/RSA/OKP JWK/指纹、kid/jwk 请求、原始签名验签和 HS256 EAB。独立 Python cryptography/OpenSSL 公开测试钥及签名覆盖 P-384/P-521/Ed25519/RSA-2048 互操作；RSA-1024、secp256k1、Ed448 为合法编码但不支持的负例。

真实文件租约与 loopback CA 测试覆盖跨算法连续轮换、缺省沿用原类型、暂存钥重启恢复、显式冲突不写文件、取消后新算法对账且不重发 keyChange、主钥已换而元数据尚未提交的跨算法崩溃恢复。普通 save 不得改变算法，提交后主钥/指纹/算法一致，账户 ID 保持不变。双层 JWS 单独验证外层旧算法及内层新算法、同 URL、内层无 nonce/kid。

工作区 315 项测试通过；后续帮助/呈现调整的 125 项 CLI 测试及跨算法部分提交恢复专项通过，严格 Clippy 零 warning。实际二进制在临时目录检查四种算法注册后的持久化/离线详情/列表、显式不匹配保留原钥，以及各级标准帮助入口。`rotate-key help` 保持位置账户名，不增加参数改写。未访问公网 CA，未验证各公开 CA 对所有算法的接受范围。

## 条款授权修改入口（2026-11-21）

工作树基于 `a129569`（含 #54 的条款原样字符串改动），Windows 原生（rustc/cargo 1.100.0）。`account update --auto-accept-new-terms` / `--clear-auto-accept-new-terms` 的验证：

- 解析：`--clear-auto-accept-new-terms` 仅在 `account update` 上可用；`--auto-accept-new-terms` 在 register（既有）与 update 上可用。两个 update flag 彼此互斥且与 `-m/--clear-contacts/--profile/--clear-profile` 冲突；contact+profile 组合保持可用；其他账户子命令拒绝这些选项。
- 开启：读取在线 directory 的当前条款值并写入授权；重复开启幂等；条款值变化记录新值；CA 无条款时仍开启、报告中说明未接受新值且保留旧值；directory 不可达时失败关闭、记录不变；非交互缺 `--yes` 拒绝且零写入；并发写入的其他字段保留；未注册账户在 discovery 前拒绝。
- 关闭：零 HTTP、保留已接受条款值、重复关闭幂等。
- 编排：开启后复跑 ensure 接受变更条款值（`auto_accepted_terms=true`）；撤销后 ensure 以 `TermsRequired` 阻断且零 POST；`account show`/JSON 反映授权与条款值；授权变更不发送 CA 账户 POST（`ca_account_update_sent=false`）。
- 报告：开启/已开启/无条款/关闭/已关闭文案与 JSON 字段；`TermsRequired` 提示补充 update 入口。
- 适配：上游 #54 将 directory 条款值改为原样 `String`；本入口按 `String` 读写，报告的 `accepted_terms_url`/`advertised_terms_url` 同步为字符串，显示前经 `safe()` 转义。

命令：`cargo test -p aster_acme_cli --locked commands::account`（66 项通过）、`cargo test --workspace --locked`（1040 项通过、0 失败）、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all --check`、`cargo doc --workspace --no-deps --locked`、`python scripts/check-doc-links.py`。未访问公网 CA、未新增 staging 账户；交互式 scope 菜单仅在单测层覆盖（索引映射），未在原生终端执行，也未扩展 PTY 脚本。

## 交互 scope 菜单注入覆盖与冲突声明去重（2026-11-21）

Review 补测，接上一段。macOS 原生（当前 stable rustc/cargo），同一工作树追加提交：

- 菜单边界：`account update` 的交互 scope 选择迁入 `interaction::update_scope_choice`，经既有 `RegistrationPrompts` 注入边界驱动（与注册 contact/profile 选择同构）。注入式单测固定菜单标签与展示顺序（防标签改动与索引映射脱节）、三个 scope 的索引映射、`Cancel` 项返回空 scope、prompt 取消传播为 `Canceled`；菜单永不触发确认或邮箱提问。
- 编排映射：`scope_intent` 纯函数覆盖菜单结果到 contact/profile/terms 意图位的映射及空 scope 取消；`update_with_transport` 中真实终端的交互分支编排行仍仅在 PTY 层验收，本轮未扩展 PTY 脚本（菜单无新增终端行为，仅消除裸 `terminal` 依赖）。
- 渲染：委托报告四态文案改为 `DelegationTransition` 派生，替代 `(previous, current)` 布尔对，删除 `clippy::fn_params_excessive_bools` 抑制；`UpdateArgs` 的 `struct_excessive_bools` 保留（五个独立 CLI 开关是参数面现实）。渲染行为不变，既有渲染测试通过。
- 解析：terms 的 9 对互斥冲突改为每对声明一次（clap `conflicts_with` 为单向生效，原先 terms 两 flag 互为对方声明属冗余）；互斥组合解析测试维持两 terms flag 与 contact/profile 四开关的全组合覆盖。
- 命令：`cargo test -p aster_acme_cli --locked commands::account`（69 项通过）、`cargo test --workspace --locked`（1078 项通过、0 失败）、`cargo clippy -p aster_acme_cli --all-targets --locked -- -D warnings`、`cargo fmt -p aster_acme_cli --check`、`python scripts/check-doc-links.py`。未访问公网 CA、未新增 staging 账户。

## update 组合 scope 报告模型（2026-11-21，issue #58）

工作树基于 main（`db8bc24`，含 #56/#57）。`account update` 报告模型重构与 scope 组合放开的验证：

- 模型：单一 `Updated(UpdateOutcome)` 承载一次调用全部 scope（contacts/profile/terms 各自独立 outcome），删除仅被 update 使用的 `ProfilePreference`/`TermsDelegation` variant 与 `RemoteAction::UpdateContact`（contacts 走 `ContactsUpdate` outcome）。组合调用不再丢弃前序 scope 的 report：contacts+profile、contacts+terms、三 scope 全组合的报告同时含全部已生效段，human 文本逐段渲染、JSON 为单个 `{name, contacts, profile, terms}` 对象（未发布格式允许形状变更，CHANGELOG 注明）。
- 编排：profile 广告校验与条款开启的 directory 读取合并为前置 preflight，先于第一个副作用（联系人提交）；未广告 profile + 条款开启的组合在 preflight 失败时整调用零副作用（记录不变、零账户 POST）。contacts（唯一 CA mutation）→ profile（reload 后保存）→ terms（租约内保存）顺序执行；本地保存失败时错误列明已生效 scope（`partial_update_error`），不再只映射 profile 一个前缀。
- 确认语义不变：条款确认仍仅对显式条款 flag + `--yes` 生效，同次调用确认的联系人替换不能代替；无 flag 的交互菜单保持单选引导。
- 解析：terms 两 flag 与 contacts/profile 的组合全部被接受；`--auto-accept-new-terms` 与 `--clear-auto-accept-new-terms` 彼此互斥且两个参数序均断言冲突。
- 端到端：loopback CA 覆盖 contacts+terms 组合恰好一个账户 POST（条款部分零 POST）、三 scope 组合后记录三字段全部生效、enable 后 ensure 静默接受变更条款、撤销后 ensure 以 `TermsRequired` 阻断且零 POST（沿用）。
- 命令：`cargo test -p aster_acme_cli --locked commands::account`（72 项通过）、`cargo test --workspace --locked`（1111 项通过、0 失败）、`cargo clippy -p aster_acme_cli --all-targets --locked -- -D warnings`、`cargo fmt -p aster_acme_cli --check`、`python scripts/check-doc-links.py`。未访问公网 CA、未新增 staging 账户。


## update 组合 scope 的撤销与取消边界（2026-11-22，issue #58）

基于 `732c221` 的未提交修复，macOS Apple Silicon，rustc/cargo 1.100.0。保留三 scope 组合与单个 `{name, contacts, profile, terms}` 报告：

- 撤销隔离：preflight 仅在开启授权时携带条款值；profile 所需的 directory 读取不构成条款同意。32 种组合覆盖 CA 有/无条款、原授权开/关、原已接受 URL 有/无、profile 设置/清除、联系人 scope 有/无。撤销后原 URL 保持不变，terms 段不声称检查或接受本次条款，联系人 POST 数量与请求 scope 一致。
- 部分失败：用在线 directory 广告的超限 profile 名称和条款字符串触发真实文件保存失败，验证联系人成功后 profile 失败，以及 contacts/profile 任意组合成功后 terms 失败；失败返回非零，错误列明此前全部已生效 scope，文件保留已提交字段，后续 scope 不执行。
- 错误与取消：操作上下文保留原始错误链，统一诊断保留 typed recovery hint，根命令沿错误链识别取消。嵌套上下文的取消仍为 130，普通保存错误仍为 1；JSON 诊断同时保留上下文和底层可操作提示。
- 快照：原元数据保留测试改为先取得旧 record 与 preflight，再写入新 profile/server_contacts，最后用旧快照执行条款变更；锁内 reload 保留后来保存的字段。另验证 preflight 后账户停用进入 pending/confirmed 时拒绝授权变更且记录不变，以及组合请求遇到 directory 故障时只读 GET、零账户 POST、记录不变。
- 原生 PTY：扩展 `scripts/test-account-terminal.py`，原 5 个注册场景与新增 14 个 update 场景全部通过。覆盖显式条款 flag 的人工同意/默认否/拒绝/Ctrl-C、撤销确认的同意/拒绝/Ctrl-C（零 HTTP）、无 scope 菜单带 `--yes` 后仍独立确认、三 scope 手动/免提示成功、组合后拒绝/取消保留 contacts/profile 证据，以及 profile 确认拒绝；实际调用 `crate::finish` 并断言其返回退出码 130（测试驱动断言 Rust 测试子进程退出 0，未将其当作真实 CLI 进程退出码验收），检查账户落盘、POST 数量与 termios 恢复。
- 文档：CLI 契约、账户设计、README/CHANGELOG 双语和文档站双语同步撤销与确认边界；CHANGELOG 基线为 `v0.1.0-alpha.3`，修订现有 Unreleased #58 条目，不单独记录同版本自修复；比较链接保持正确。

本轮命令：`cargo test -p aster_acme_cli --locked commands::account`（76 passed、2 ignored，忽略的 PTY fixture 由脚本单独驱动）、`python3 scripts/test-account-terminal.py`（19 场景通过）、`cargo test --workspace --locked`（含 doctest，全部通过）、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all --check`、`cargo doc --workspace --no-deps --locked`、workspace 依赖/import/features/doc-links 检查及 `python3 -m unittest discover -s scripts/tests`（14 项通过）。未访问公网 CA，未执行 Linux/Windows 原生验收；推送前在 `9fcf401` 补跑其余原生 PTY：确认输入 18、Provider 32、PKCS#12 部署 5 个场景均通过。以上为提交前本地验收；推送和远端 CI 状态另行核对。

CodeRabbit CLI 首轮以 `9fcf401` 相对 `origin/main` 审查 22 个文件，返回 `review_completed`、0 条 verified finding、1 条 unverified finding（review card `4dd51d19-a14f-40ef-a4ae-9478c468944a`）。人工核实该文案问题成立：组合调用的条款段不得笼统声称整次调用未发送账户请求；改为明确仅条款授权本身未发送账户请求，并在真实联系人 POST 的组合测试中断言该范围。后续 CLI 复审结果与最终 revision 单独核对。


## CodeRabbit CLI 第二轮边界复核（2026-11-22，issue #58）

第二轮审查 `86cb693`，review card `82fe3015-4734-4411-858d-12cab1c2799d`，返回 5 条 `minor`。对照当前调用链与依赖源码核实后处理：

- profile 菜单直接使用 preflight 广告，选择与保存校验保持同一快照；PTY 断言整个菜单流程只有一次 directory GET。
- `--clear-profile --clear-auto-accept-new-terms --yes` 在没有 directory 服务的真实文件 fixture 上成功，零 HTTP，原已接受条款保持不变。
- profile 保存移除锁外快照写回，确认后持锁 reload、复核身份和准入，再记录真实 previous/current。竞争租约测试验证随后保存的其他字段及准确的 previous 值得到保留；停用 pending/confirmed 时 profile 与 terms 均拒绝修改。
- terms 在持锁后检测 accepted_terms_url 快照冲突，保留并发值并返回错误。矩阵覆盖不同新值、同一目标值、并发清空和未公布条款；PTY 在真实组合调用停留于条款确认时写入新值，确认后验证联系人/profile 已生效、条款新值未被覆盖、`crate::finish` 返回 1。
- 核对 Forge utils alpha.3 `StateDirectory::atomic_write` 的 rename → directory sync 顺序，确认错误可能晚于文件替换。因此 profile/terms 错误报告 update 未完整完成，保存错误另说明结果未确认并提示 `account show`，不再断言“未保存”。真实文件上限失败测试覆盖诊断和前序结果保留；本轮未向内核注入 rename 后目录同步故障。
- 明确 PTY 证据边界：脚本运行 Rust 测试程序并要求子进程退出 0；fixture 断言 `crate::finish` 对拒绝/取消返回 130，不能称为 CLI 可执行文件进程退出码验收。

第一次默认并发账户复测 78 passed、1 failed：未修改的 `registration_saves_explicit_contact_before_discovery_failure` 在 loopback accept 的 2 秒期限处报 `Elapsed`。该用例单独复测通过；按测试指南以 `--test-threads=2` 复测账户测试 79 passed、2 ignored。账户 PTY 扩展为 5 个注册与 16 个 update，共 21 场景通过。原失败日志保留，不修改注册测试预算。


CodeRabbit CLI 第三轮审查 `3dbe0f6`（review card `a00a2aa4-9057-45d6-b8d4-519c56f73e8f`），两条 `minor` 均核实处理：开启授权前在租约内比较 `auto_accept_terms_updates` 与确认快照，避免旧确认覆盖并发撤销（矩阵覆盖原/新授权开关与 CA 有/无条款，8 种组合）；terms preflight 使用 `ContextError` 保留 `TransportError`，单独开启与三 scope 组合在 directory 429 时保留 60 秒 Retry-After 提示，零账户 POST、原记录不变。


## PR #60 托管 coverage 与线上 review 复核（2026-11-22，基于 `84025ee`）

读取当前 PR revision 与 CI run `44965919797` 的原始 LCOV，逐行映射到 `origin/main` diff，复现 122 条未覆盖新增可执行行：mutation 120、render 1、main 1。多数是账户 PTY fixture 与交互路径；普通平台检查运行了账户 PTY，但 coverage job 只合并部署 PTY 数据。改为在同一 `CARGO_TARGET_DIR` / `CARGO_LLVM_COV_TARGET_DIR` 下执行账户和部署驱动；账户驱动增加 `--binary PATH` 以复用插桩测试程序。补充缺失/空 profile 广告不提示、profile 密钥算法不匹配拒绝写入、联系人 valid/deactivated/revoked/未知状态渲染与控制字符转义测试。

线上 review `6009169314` 的 1 条 Major、2 条 Minor 对照 `84025ee` 核实：

- 授权位快照检查同时适用于开启与撤销；16 种矩阵覆盖目标开/关、快照授权开/关、并发授权开/关、CA 有/无条款。开启授权时，无公告也要求 accepted_terms_url 与确认快照一致；有公告则额外允许并发值恰为该公告，冲突保存值不覆盖。
- 联系人更新使用服务层 `ContactUpdateError` 保留未提交、明确拒绝、远端结果未知、CA 已接受但本地观察保存未确认四阶段证据。库注入保存前/替换后失败，CLI 通过真实文件故障使 POST 200 后保存失败，断言 JSON 保留 CA 已接受证据且 profile/terms 不执行。POST 前 nonce 故障不算联系人提交；明确 400/403 ACME Problem 与 408/429/5xx、非规范 2xx、坏响应/超时分开，不自动重放。review 中“非 200 均表示 CA 未变更”不成立，未知结果必须诚实保留未知。
- 诊断保留底层提示，未知结果仍给出人工验证/禁自动重放，并保留 Retry-After。库 README、CLI 契约、账户设计和双语 CHANGELOG 同步错误返回类型与证据边界。

插桩全量的双线程复跑曾在未修改的 inspect deadline 与 revocation timeout 两项测试触发请求次数 0/预期 1；单测试线程完整插桩运行通过，未扩大或更改其时间预算。本地 LCOV 合并账户 PTY 前后与最终推送状态另行核对，托管 89.07789% 结果不代表本地未推送修改。


本地 LCOV 对当前工作区相对 `origin/main` 的新增可执行行统计：合并账户 PTY 前 1357/1475（92.00%），合并账户与部署 PTY 后 1474/1475（99.93%）；mutation 1171/1171、render 127/127、main 1/1。计数包含仓库被 LLVM 记录的测试/fixture 行，不等同于全仓覆盖率；剩余 1 行是库联系人更新的身份拒绝分支。单线程完整 workspace/all-features 插桩测试通过，最后 nonce 阶段分类补充通过账户相关插桩复测；账户 PTY 21、部署 PTY 5 场景合并成功。

本地 CodeRabbit CLI 对本轮 16 个未提交改动文件审查返回 `review_completed`、0 findings（review card `42713204-ba58-4282-89aa-70d5ded93aec`）。本地覆盖率与 review 不代表新 revision 的托管 Codecov/CI；推送后须重新核对远端结果。

最终未插桩验证：`cargo test --workspace --all-features --locked -- --test-threads=1`（含 doctest）、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all --check`、`cargo doc --workspace --no-deps --locked` 全部通过；workspace/import/feature/doc-links 检查、14 项 Python tests 与 Actionlint 均通过。账户/部署插桩 PTY 共 26 场景通过。原双线程插桩失败证据保留，最终未调整那些测试的期限。


## PR #60 review `6009341561`（2026-11-22，基于 `7c8e89c`）

逐条核实 3 条 Minor（其中 2 条位于 diff 外）：

- profile 不再把 wants_contacts 当作已确认；无 `--yes` 时，contacts/profile/terms 分别展示目标并确认。PTY 更新原三 scope 场景，并新增 contacts 已提交后拒绝 profile 设置、Ctrl-C、拒绝 profile 清除：返回取消 130 的 `finish` 值，保存原 profile，条款未启用，错误只保留联系人已生效证据。带 `--yes` 不出现三类确认提示。
- `account show` 文本始终显示本地 Default profile：未设置时为 `(none; the CA default applies)`。渲染矩阵覆盖在线/离线、设置/未设置与控制字符转义；真实离线 show 测试覆盖 key-only/pending/registered，不要求密钥、零 HTTP、文件不变，JSON 保持原字段语义。
- transport 的 `RetryPreparation` 保存首次 badNonce 拒绝和新 nonce/重签准备错误，submission 标记仍表示当前是否有未确定的请求。联系人分类区分首次发送前失败、明确拒绝但无法重签、重签 POST 后未知；不再把第一次已发送且被拒绝的 POST 报为未提交。库测试覆盖重试预算 0/1/5、缺失/非法 Replay-Nonce、首次签名失败/第二次签名失败、重签后 503/坏响应/超时/成功，验证 POST 数量、原观察不变与错误来源。CLI JSON 断言同时保留拒绝和重签失败原因。
