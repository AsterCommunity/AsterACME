# 手动 DNS-01 签发验收

## 规范与能力边界

实现对照 RFC 8555 原文 §7.1.3（订单与 expires）、§7.1.4–7.1.5（授权/challenge）、§7.4（newOrder、finalize 与 CSR）、§7.4.2（PEM 链下载）、§7.5.1（通知与轮询）、§8.4（TXT 摘要），并复用 §6 的精确 URL、kid/JWS、nonce、POST-as-GET 和错误策略。证书/CSR 采用 PKCS#8、PKCS#10 和 X.509/SAN。

当前实现manual_dns/dns_persist/manual_http/webroot/standalone/tls_alpn；DNS Persist仅按固定草案版本实验性支持，详见本页专项记录。CLI负责人工/文件/TLS发布，ACME负责方法和材料及CA状态推进；DNS预检建议性固定限5秒，不覆盖取消/整体期限，人工首次脚本仍返回待办。普通测试只使用数字 loopback HTTP/TLS 显式测试策略，不改生产默认 CA，也不安装任何测试根。

TLS-ALPN专项覆盖：默认443及自定义监听地址、每域名单独证书、单DNS SAN、critical `id-pe-acmeIdentifier` DER摘要、SNI/`acme-tls/1`门控、重复/混合材料拒绝、恢复重建及终态释放。普通Rustls客户端拒绝未知critical扩展是预期行为，ACME验证器应按RFC8737读取该扩展。

端到端 TLS-ALPN loopback CA 测试通过真实TLS握手检查SNI、ALPN及challenge证书摘要后才把mock订单转为ready，完成固定CSR finalize和下载；轮询上限后重启会重建挑战证书且不重复ack/newOrder。Resolver测试还覆盖新SAN增量加入、同摘要复用、冲突摘要不覆盖已发布证书，以及占用端口、取消、过期及活动连接关闭。IANA Error Types 在线映射由每周GitHub Actions读取官方CSV，不保存注册表快照；脚本单测使用内存CSV验证增删差异，不依赖网络。

TLS-ALPN使用真正的loopback TLS握手推进mock ACME订单，覆盖两域名证书选择、增量加入域名、冲突摘要不覆盖旧挑战、恢复已ack challenge不重复POST、验证后finalize/download/in_use、取消和监听释放；IANA Error Types另由`scripts/check-iana-acme-errors.py`在线检查，专用workflow每周一运行并在相关PR运行，常规脚本单测不依赖网络。

## 本地证据

文件适配器与真实签名 transport 连接 loopback CA，覆盖完整新建→两条同名 TXT 待办→重启恢复→通知两个 challenge→授权 valid→订单 ready→固定 CSR finalize→valid→PEM 下载/检查→in_use 切换。校验世代只创建一次，私钥/CSR 字节不变，同名多值不会覆盖；最终 SAN/公钥与申请一致，清理提示保留。

边界包括：过期订单与授权（force 也不能继续）、pending 必需 expires 缺失、非法 RFC3339、重复授权 URL、错误域名、创建响应丢失后禁止重下单、保存 Location 后坏响应可诊断、badNonce 同一申请重签、submitted finalize 的 ready 只轮询、取消/deadline、材料损坏/链接/未知版本/权限/锁竞争、同名多个世代、错误私钥/SAN/PEM 不更新 in_use。只读 inspect 验证不发 challenge/finalize。DNS 检查验证单 RR 分片拼接、多 RR 共存，以及建议性预检不忽略取消/期限。

CLI 解析/选择测试验证 -d/-a/-n/-c/-f、resume 与新申请参数互斥、operation 仅用于恢复、order 无写命令、JSON 多候选不猜最新、申请时间输出。独立 CLI/PTY 进程验收结果以最终执行记录为准，不把库测试声称为人工公网 DNS 验证。

## Pebble 端到端集成层（2026-12-22）

`cargo test -p aster_acme --features test-support --locked --test pebble` 在 Docker 中起 `ghcr.io/letsencrypt/pebble`（`PEBBLE_VA_ALWAYS_VALID=1`），覆盖协议交互与失败路径的第三层证据：

- 完整签发链路走真实 TLS 与真实 ACME 协议序列：directory、注册、newOrder、challenge 触发、finalize、证书下载；transport 通过 `HttpPool::testing_with_trusted_certificates`（`test-support` feature，非默认）信任测试自签的 Pebble TLS 根，证书与主机名校验全程开启。断言签发叶证书 SAN 精确匹配请求标识、issuer 属于 Pebble 签发链、有效期已生效。
- badNonce 失败路径：`PEBBLE_WFE_NONCEREJECT=100` 时 Pebble 拒绝每个 POST。`bad_nonce_retries: 0` 断言首次拒绝以 `badNonce` problem 分类上报；`bad_nonce_retries: 3` 断言重试循环逐个消耗响应 nonce 并在有界次数内以同类拒绝终止，不悬挂、不无界循环。"拒绝后重试成功"的正路径仍由进程内 transport 测试覆盖——Pebble 没有"只拒一次"模式。
- authz 复用：`PEBBLE_AUTHZREUSE=100` 下第二个 order 的授权观察不得出现 pending 态（复用的授权在 order 响应中已 valid，工作流直接跳过轮询），首个 order 的 pending→valid 观察作为对照保留在主场景。

边界：VA 短路使 challenge 不做真实网络验证；challtestsrv DNS/HTTP 仿真仍未覆盖（阶段 2 见 #151）；EAB、吊销、ARI、账户换钥与续期场景见下节；无 Docker 的环境自动跳过。该层不改变平台验收边界，CI 由独立的 `e2e-pebble` workflow 可选执行。

### Pebble 阶段 1 协议面与续期场景（2026-12-25）

`harness` 现在为每个实例生成并挂载 `/test/config/pebble-config.json`（`retryAfter` order 5 / authz 3，以及按需的 `externalAccountBindingRequired` 与 `externalAccountMACKeys`），暴露管理接口 HTTPS 15000。新增场景（全部复用 `PEBBLE_VA_ALWAYS_VALID=1`、真实 TLS 与内存 store）：

- **吊销（#152）**：签发后分别以账户 `kid` 与证书公钥 JWK 调用 `revokeCert`；两种路径均本地确认并让 Pebble `cert-status-by-serial` 返回 `Revoked` 与精确 `Reason`（Superseded / KeyCompromise）。已吊销重吊以 Pebble `alreadyRevoked` problem 分类；新会话重新请求也由客户端归类为 `Confirmed`。原始 JWS 负路径断言无效签名返回 `malformed`、另一有效密钥的 JWK 返回 `unauthorized`，且不改变证书状态。
- **ARI（#152）**：发现 `renewalInfo` 端点并确认签发后计划来自真实 ARI 查询（`source=ari`、证书 ID、Pebble 建议窗口位于当前时刻之后，`next_check_at` 约 6 小时后），此时刷新跳过且 `renewal_due` 为 false（窗口外）。吊销后再次查询得到 Pebble 的立即建议窗口已过（过去的一小时区间），计划在该窗口内取样且 `renewal_due` 为 true（建议窗口已过且续期已到期）。Pebble 每次打乱 order 的授权 URL 数组，`parse_order` 现在按集合比较授权 URL，同时保留 `finalize` 与集合变化为协议违规（单元测试覆盖）。
- **账户换钥（#152）**：注册后 `keyChange` 从 P-256 轮换到 P-384；新钥可继续通过真实 CA 签发证书，旧 thumbprint 不再解析本地记录，旧钥签名的账户请求被 Pebble 以 `malformed` 拒绝。
- **EAB（#152）**：自定义配置开启 `externalAccountBindingRequired`，directory 发现 `externalAccountRequired=true`；缺凭证注册本地返回 `ExternalAccountRequired`；正确 HMAC 注册成功并持久化有效账户；错误 HMAC 由 Pebble 返回 HTTP 403 `unauthorized` problem。
- **同名续期（#153）**：首次证书的 ARI 计划未到期时 Scheduled 准入返回 `NotDue` 且不写世代；`Now` 准入创建带 `renewal_of` 固定键/CSR 的第二个世代，晋升前旧 `in_use` 保持选中；Pebble 签出第二张证书并携带 `replaces` 后新世代晋升，旧世代保留为历史且链不变，旧 operation 的 `expected_in_use` 被拒绝为 `Stale`。
- **换钥算法续期（#153）**：即使 Scheduled，指定 P-256 也会立即创建设定为 P-256 的新世代；Pebble 签发 P-256 证书后晋升，旧 P-384 世代与证书链保留。
- **CA Retry-After（#153）**：显式配置 order 5 / authz 3；本场景关闭 VA 短路并设置 `PEBBLE_VA_NOSLEEP=1`，通过容器 `host-gateway` 可达的测试进程内 HTTP-01 应答器等待客户端观察到 pending 授权后才返回（10 秒有界）使授权确定地保持 pending，客户端观察到来源为 `RetryAfter` 的等待事件（约 3s 与 5s）、真实等待时长不小于对应延迟，且持久化检查点的 `next_poll_at` 与保存时间差落在配置窗口内；本地 200ms 轮询间隔没有缩短 CA 期限。
- **续期失败与恢复（#153）**：续期 finalize 收到真实 Retry-After 后注入本地保存失败，错误按 `Counted` 计入；失败记录的 `renewal_failure` 提取 `ca_retry_at` 等于已保存 `next_poll_at`，写回旧 `in_use` 世代（`failures=1`、`retry_at=+60s`、`ca_retry_at` 保留）。立即续期被 `CaBackoff` 拒绝；期限过后恢复同一子世代且固定 key/CSR 不变，最终下载并晋升。

边界：除 Retry-After 场景的本地门控 HTTP-01 应答器外，其余场景仍用 `PEBBLE_VA_ALWAYS_VALID=1` 短路 VA，challenge 不做真实网络验证（完整 challtestsrv 仿真与三类 challenge 真实校验见阶段 2 #151）；续期失败注入发生在真实 CA Retry-After 后的本地适配器保存边界；不替代真实 CA staging 或公网 DNS 验收。

## 尚未验收

未执行真实断电注入、Windows ACL 或硬件密钥。真实 CA staging 签发、Cloudflare provider 自动写入与完整公网传播已有用户实测验收（见[Cloudflare ADPP 实测验收](#cloudflare-adpp-实测staging签发验收2026-11-16)）；provider 中断恢复、preexisting TXT 保留、dns_external 续期、CNAME 委派与其他厂商 provider 仍单独验收。相邻证书签名验证不代表公众信任路径验证；客户端不会将 staging 根加入系统。ARI续期计划、TLS-ALPN-01和账户签名吊销有本地mock/存储/loopback TLS验收，吊销、ARI、账户换钥与 EAB 另有 Pebble 端到端层（见上节）；周期调度的当前契约见[生命周期](certificate-lifecycle.md)。

部署专项使用临时目录、真实证书产物与 Rust 测试子进程，覆盖当前版本发布、同版本幂等跳过、续期后新版本/密钥发布及绑定保留、多目标失败继续、非零退出有界重试、启动失败、超时/取消检查点和不自动重放、发布失败后显式恢复、租约与续期/移除互斥、移除绑定保留发布文件。渲染测试覆盖空列表、全部状态配色与可见宽度对齐、控制字符转义、单次及批量 JSON/退出码和命令参数不回显；存储测试覆盖目录/精确路径、非法参数和链接拒绝。PTY 另验证无名称选择（Enter）和取消（Escape）；这些均不代表真实 nginx/systemd 或 Windows 服务 reload 验收。

## 常规验证

```sh
python3 scripts/check-workspace-deps.py
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo doc --workspace --no-deps --locked
```

并发开发时设置独立 CARGO_TARGET_DIR，避免占用用户构建目录。短超时回归用例给 nonce/请求到达留出调度余量，再以超过请求预算的服务端延迟验证超时；不依赖几十毫秒的 CPU 调度速度证明 mutation 是否已发送。

2026-11-11 初始签发阶段验收：159 项 workspace 测试通过，严格 Clippy、workspace 依赖/独立 package.version 策略、格式和 whitespace 检查通过。独立 CLI/PTY 进程验证短参数、参数冲突、只读 list/show、expiry 文本与 JSON、多申请显示不同申请时间、脚本歧义拒绝，以及取消退出 130 且 journal 字节不变。所有进程使用独立临时 data dir，未操作真实 CA。

嵌入式会话另覆盖同一 IssueSession 连续调用两次 manual action_required：读取最新 durable journal，维持同一 operation/order/TXT，不重复创建订单。run/inspect 独占借用 session；文件会话的异步 I/O 队列将已启动的阻塞写许可随任务持有，取消后下一次读取会等待前次持久化，避免旧快照或未结束写入越过恢复边界。CLI 成功输出实际 fullchain 与 PKCS#8 DER 私钥路径；人工恢复提示默认使用证书名称，JSON 提供带精确 operation ID 的脚本恢复命令。

人工发布等待期间订单或授权也可能过期：通知 challenge 和提交 finalize 之前，在持久化 intent 后再次核对期限。新增延迟 publication 回归验证等待中跨过 expires 后，即使 force=true 也不会通知 CA。


后续统一与修复验收：当前 194 项 workspace 测试通过。CLI 入口收敛为 cert issue/list/show，-c manual_dns 是唯一验证实现选择，没有旧 order/--solver/dns-01 参数兼容。新增回归覆盖无名称引导、三列简短选择、重复标签的独立行身份、account/cert 彩色且值对齐的统一详情、离线/verify 字段一致与准确 source/verified、固定 UTC 秒级时间、蓝色 Tips、WARN/DONE、人类进度事件与 JSON 静默。测试文件审查合并为每文件一个末尾 tests 模块，测试 helper/import 不混入生产实现。

实际 staging 授权只读诊断发现 tls-alpn-01、dns-persist-01、dns-01、http-01 同时返回；dns-persist-01 无 token、带 issuer-domain-names，原模型因此报 missing field token。按 RFC 8555 §7.1.5 与 §8.4，将方法字段留在 protocol 扩展数据中，只有选中的 DNS-01 必须有合法 token。protocol 测试保留未知对象字段和非常规 token 类型，签发回归验证扩展共存时正常完成且选中的 token 缺失/非法时零通知。dns-persist-01 依据 draft-ietf-acme-dns-persist-02，仅保留不执行；规范状态和 LE 部署状态不是同一件事。未重新对真实 CA 下单或完成新验证；用户自行签发的终端记录与本地验收分开。

新增完整产物集合测试验证 fullchain/leaf/CA 拆分、PEM/DER 私钥同一性、叶子单独返回时空 CA 文件、文件权限和任何导出失败不切换 in_use。布局为时间加随机后缀，与 in_use 相对 symlink 同级；覆盖两次切换保留历史、暂存链接崩溃恢复、外部 symlink/用户同名 in_use/临时文件碰撞拒绝、不读取旧 generations 目录。额外普通文件、目录和未识别链接不阻止列举；对已识别托管 journal 继续拒绝损坏或不安全链接。账户删除有额外内容时仅移除托管资料并保留原目录/锁和用户文件。

账户/config 回归覆盖七个已有账户命令缺失身份时在确认/HTTP/建账户目录前拒绝、结构化 Hint 包含 --name/--data-dir、切换缺省 default_account 安全插入、重复切换不变、注册成功后条件补回默认、移除默认再补回、已有并发选择不覆盖、缺省 contact 写入、注释/格式保留、未知版本/错误表类型/损坏文件拒绝且文本不改、并发联系人/默认更新。toml_edit 用户文档读改写集中到同一个锁内 edit helper，可选字段用 get/insert，不用索引读取缺失字段。

密码学后端统一 rustls + AWS-LC；独立公开标量测试钥和外部 cryptography 生成的 PKCS#8/ES256 签名验证标准互操作，HS256/JWK/换钥/签发全量回归通过。依赖统计（同一 macOS target normal+build 口径）由 277 降到 258，Cargo.lock 全平台/测试条目由 355 到 334。没有 native-tls/openssl-sys，CI 增加 TLS 后端守卫；Cargo.lock 中平台根证书探测组件不等于 OpenSSL TLS。


本轮参数和依赖验证：200 项 workspace 测试通过（在同一候选版本上运行），包括 cert -y/--yes 的短/长参数、终端确认跳过、DNS checker 仍调用、force 不被隐含、首次 yes+force 仍返回待办、取消/期限，以及全部现有命令确认/强制/条款选项的作用域矩阵。common/args 共享参数、-m 联系人、cert show 位置/命名目标互斥与非法输入边界均覆盖。Forge/AsterFs registry 切换与 base64 0.23.1 后重跑签名、EAB、CSR、换钥、签发、恢复与存储测试；测试不访问公网 CA。


Registry/参数与 release 收尾：200 项 workspace 测试和严格 Clippy 通过。以 opt-level=z、lto=true、codegen-units=1、debug=0、panic=unwind、strip=debuginfo 构建实际 macOS arm64 release CLI 成功；version --json 确认 profile=release，nm 确认函数符号保留。二进制约 7.6 MB（7,605,024 字节，此构建/平台样本，不作为跨平台体积保证）。--help 和 cert issue --help 的 release 进程确认产品版本与 -y/--yes；本轮仍无公网 CA mutation。

## ARI 与证书吊销验收（2026-11-11）

本轮 228 项 workspace 测试通过，严格 Clippy、workspace 依赖/TLS 策略、格式和文档构建通过。新增覆盖 RFC 9773 附录证书的 DER 序列号前导零、原有效期 2/3 回退、窗口随机边界/相同窗口不重抽、Retry-After delta/date/缺省及限值、无端点/无 AKI、短请求超时和 5xx 有限指数退避、取消和重启后请求期限保留。真实文件会话验证 fallback/ARI 选时落 TOML、重新打开保持计划和密钥，首次网络失败不撤回产物。

吊销测试核验账户 kid/精确 URL/nonce/真实 ES256 签名、DER 叶子和可选 reason、200 空 body/alreadyRevoked、未签发/身份不符/无端点/保存失败零提交、明确拒绝、未知状态/5xx/超时/取消/确认写失败保留 pending，显式重试保留原原因、已确认重复不请求。文件集/in_use 不变，confirmed 不再查询 ARI 或恢复签发。CLI 检查名称/ID、原因和参数作用域、JSON、缺失目标零账户/证书写入；人工输出统一 Next renewal，吊销后 disabled、未确认 suspended。Nonce 回归确认成功 POST 缺少/非法 Replay-Nonce 仍保存结果，下一次 HEAD 取新 nonce。

没有执行真实 CA 吊销或新的公网签发，不声称周期唤醒/实际自动续期已完成；daemon 和 newOrder.replaces 留给后续实现。

## 托管身份与删除范围验收

默认名称改为主域名加八位随机后缀，显式重名拒绝，自动分配只对 NameAlreadyExists 换串重试。存储竞争测试证明同名并发只有一次成功声明；CLI 分配测试实际制造名称碰撞，并核对另一名称被分配、原文件不变及权限错误不触发重试。极限域名只截短管理名称前缀，不改原 SAN。

续期存储入口固定从 cert.toml 定义读取域名/账户/CA/验证配置，拒绝不匹配账户；新版本固定独立密钥/CSR且失败保留旧 in_use。默认列表每个托管证书一行，默认 show 选 in_use，不将历史当作当前；历史可显式展开并保留完整 SAN，只有 in_use 的计划参与活跃查询/调度。分别测试单次/history/revoked/all 清理、未确认吊销不匹配、保留 pending、清空 in_use 不回退、无匹配零副作用、未知文件/链接/锁 inode 保留和中断标记。历史证书仍可按精确 ID 查询订单，但不因此激活其续期计划。

本轮全量 252 项测试通过；不含公网 CA 请求。250 ms 的 HTTP 超时测试在并行负载下出现请求尚未到达 loopback server 就超时的调度问题，已改为一秒请求预算与三秒服务端延迟，仍严格验证三次有界重试或 mutation 不重放。本轮不声称 CLI renew/daemon 已实现，旧存储 schema 不自动兼容或迁移。

## Forge HTTP alpha.2 feature 边界验收

HTTP 单独升级到 registry 的 =0.1.0-alpha.2，utils/macros 保持 alpha.1。workspace 只启用 json、rustls-aws-lc-rs、system-proxy；直接 reqwest 依赖关闭默认且不另选 features，HttpClient 显式选择 TlsBackend::Rustls。生产 normal/build feature 图确认无 form/query/multipart/stream/charset/http2/default 入口；系统代理与 rustls 平台根行为保留。

同一 macOS target、normal+build、去重包口径从 258 降至 246；全平台/测试 Cargo.lock 条目从 334 降至 326。被移除的可选依赖包括 encoding_rs、mime_guess、serde_urlencoded 和 wasm-streams。252 项 workspace 测试及严格 Clippy 通过，TLS 守卫继续拒绝 native-tls/OpenSSL；没有真实 CA mutation。

## 证书密钥与吊销原因扩展验收

本轮 261 项 workspace 测试通过：八种 KeyAlgorithm 均实际生成 PKCS#8/CSR，并用独立 AWS-LC 验证器核验 CSR 签名（P-521 SHA-512 单独选择其验证算法），校验证书公钥/SAN、PEM 与 DER 私钥一致、错钥拒绝。真实文件会话逐项完成落盘、重启打开、固定 CSR 不变、算法不可篡改、续期准备保留类型并生成新密钥；digest 未变但保存算法不符也拒绝。包含实际 RSA 8192 生成，无 OpenSSL 或新密码学依赖。

CLI 枚举驱动八种 key-type 解析、默认 ecdsa-p256、短参数 -k、resume/显式 key-type 互斥、未知算法拒绝，issue 新建/恢复输出实际选择，列表/详情/JSON 显示一致字段。十种 RFC5280 已分配原因逐项核验 struct→JSON 数字编码；7/越界/负值拒绝，CA badRevocationReason 保留且不冒报吊销成功。账户签名仍 ES256。没有真实 CA 签发/吊销，本地生成能力不等于所有公开 CA 接受。

固定CSR拒绝恢复回归实际模拟 P521 badCSR、P384 共享相同 order 成功、P521 重启后返回原错误且零额外请求，原钥/CSR不变且不写错误产物。ProblemKind 覆盖RFC8555的24项标准值及未知URI往返，线上URI序列化不变；公共CLI诊断测试覆盖badCSR、badRevocationReason、未知问题、限流和identifier子问题。此前没有持久化的真实失败原因不可从后来的valid订单还原，本轮不猜测补写或重放真实CA操作。

最终收尾：266 项 workspace 测试、严格 Clippy、workspace 依赖/TLS 策略、格式、文档构建及 whitespace 检查通过；新增公共 problem 诊断正常/未知/子问题/限流回归。所有运行使用独立构建目标目录，真实申请数据仅只读核对；没有提交新订单、重新 finalize 或吊销真实证书。

## 单次续期、全库状态检查与 in_use 命名验收

本轮283项workspace测试通过（79客户端、102 CLI、77存储、13 core、10 protocol、2 validation），严格Clippy、格式、依赖/TLS策略和whitespace检查通过。续期覆盖到期边界、--now独立语义、not_due无产物/订单/HTTP、变更in_use及未确认吊销拒绝、同predecessor续期恢复、固定密钥/CSR、取消后旧in_use保留、无ARI省略replaces、有ARI真实JWS payload及回显检查、缺失/错误回显不重下单，以及旧结果禁止覆写后来改变的选用版本。常规测试不访问公网CA。

账户/证书删除在根.locks保持原inode，成功清理无用户内容的对象目录；用户额外文件和失败标记边界仍覆盖。全库状态路径检查将结果JSON改为ActionRequired/Completed/NotDue标签枚举，not_due不再冒充错误；移除account remove对未查询远端状态的断言，account list提供实际刷新/失败计数，通配符授权与裸域名分开显示。统一选择器行使用ChoiceLabel（名称/摘要/UTC时间/状态/标记）和同一terminal索引身份。默认不显示重复标记，版本视图In use: yes/no。内部、字段、symlink路径统一in_use，无current别名或旧格式迁移。

独立CLI子进程使用临时目录验证默认in_use/历史/精确operation视图、歧义脚本拒绝、history/revoked/all清理、保留pending/用户文件、外置锁；version --json为0.1.0-alpha.2，renew帮助不暴露域名/账户/密钥覆盖参数。所有六个workspace包独立声明该版本，未发布任何包、未操作真实CA或用户数据。

## 批量续期验收

cert renew --all 本轮全量292项测试通过（79客户端、111 CLI、77存储、13core、10protocol、2validation），严格Clippy、格式、依赖/TLS策略、文档构建与whitespace通过。新增参数范围/名称互斥、顺序执行、单项失败继续、手动待办后继续、空库存、无in_use跳过、预取消/进行中取消、提交成功同时取消仍保留完成项、实际证书锁超时后继续，以及批量汇总JSON的完成/待办/失败/取消与逐项结果一致性测试。

真实本地账户/证书适配器回归核验not_due零新版本/密钥/HTTP、缺失账户不阻塞其他证书、--now时loopback连接失败保留原in_use和待恢复版本。独立CLI子进程使用临时目录与本机TLS阻塞监听器，验证空批次、混合失败/未到期/无选用版本结果、stdout单个JSON且stderr无第二份错误、失败退出1、SIGINT退出130及剩余项不执行。现有人工DNS首次yield和恢复、ARI/replaces、超时/重试/取消/原子产物等库回归继续通过。

本轮未访问公网CA、未修改真实账户或证书、未扩展账户密钥算法、未启动daemon。全量库存损坏在安全枚举阶段整体失败；不能宣称能跳过任意损坏目录继续处理。

恢复交互收尾：112项CLI测试及严格workspace Clippy通过；--resume未带名称使用类型化Choose/Named意图，终端仅枚举未完成申请，JSON/脚本不猜目标。独立PTY/JSON进程验收确认选择包含UTC申请时间、完成申请被排除、取消退出130且journal字节不变、不创建账户；DNS未就绪/解析器错误/超时仅WARN后继续CA，取消仍终止。全部使用临时目录，不发公网CA请求。

批量输出精简验收：114项CLI测试、严格Clippy、格式/依赖/TLS/whitespace检查通过。移除重复计划表与Checking renewal逐项日志，保留有工作时的数量简报，最终表按名称顺序输出；全未到期一句总结，其他人类计数仅非零，JSON完整不变。独立CLI子进程验证两项全未到期stderr无进度、结果只有一个有序表与总结，--now两项loopback失败仅一条数量简报、失败计数不混入零项；原JSON/取消/部分失败进程验收继续通过。只使用临时目录及本机拒绝连接地址，未操作真实CA。

## 方法驱动HTTP与恢复诊断（2026-11-11）

当前工作区363项通过：ACME库86、CLI163、storage88、core14、protocol10、validation2；严格macOS/Windows GNU all-targets Clippy零warning，工作区文档构建及依赖/feature策略检查通过。Windows结果为交叉构建检查，不代表本轮完成Windows原生HTTP运行验收。

新增loopback CA流程使用真正账户签名、固定CSR和与保存密钥匹配的证书：manual_http先返回精确URL/path/content并在重开会话后复用原order；webroot无人工提示签发、清理，并以保存定义完成真正的第二次续期。包含方法不匹配、token改变/缺失/非法、CA未提供HTTP、授权已过期、发布后取消并恢复、清理时文件被用户修改但证书仍保留成功、保存方法/config被篡改时open/save拒绝。

webroot文件边界检查既有同内容借用、不同内容不覆盖、独占所有权硬链接重启恢复、文件替换或修改不删除、同级目录/文件symlink拒绝、过长token/内容和控制字符、只有新文件/目录设置Unix公开读取权限而既有用户权限不变。私钥/CSR不进入webroot。

相似定义匹配覆盖域名无序集合、账户/CA/指纹、方法/实现/config、算法及所有未完成阶段；创建意图已提交但URL缺失仍是可见候选，却不重发newOrder。明确CSR拒绝、过期和invalid排除。实际CLI脚本/PTY验证默认脚本阻止隐式复用、唯一匹配opt-in、多个匹配拒绝、交互包含UTC时间且取消130、显式独立名称及不新增或修改旧材料。

DNS建议性预检覆盖有/无TXT、系统解析器错误、独立短超时均可继续；取消和总deadline仍停止。删除skip/force参数并有解析拒绝测试，--yes不选择目标、不替代首次人工待办。日志测试覆盖托管名称、创建时验证实现/方法、STATUS与ORDER STATUS有色/无色独立对齐。

历史版本的 --debug 实际二进制验证（#86 起改用 `lifecycle` 阶段名）：已有unconfirmed创建在CA directory发现前失败，输出安全new_order_intent_saved/has_order_url检查点；可恢复请求的传输失败输出请求类别、耗时和错误分类。RUST_LOG=trace加--json仍只有一个错误JSON，key/CSR/journal字节不变，无crash.log副作用。诊断日志不包含私钥、CSR/JWS正文、HTTP正文或nonce值，不能补回以前已丢失的Location。

本轮未对公网CA或真实用户DNS/账户执行修改；用户提供的staging终端结果与上述本地证据分开记录。未增加旧schema读取、参数别名或自动迁移。

HTTP跳转与等待来源收尾：实际用户staging记录表明HTTP80入口302到HTTPS后可签发；本地建议性预检调整为最多10次HTTP/HTTPS跳转，并共享2秒预算及8192字节上限，HTTPS仍执行正常TLS校验，不采用CA可能使用的跳过证书策略。回归覆盖重定向到正确内容、循环11次请求上限、无Location/非法scheme、内容不匹配/超限；ACME签名请求禁跳转测试保持。每次等待不再被进度节流隐藏，debug输出响应解析后的Retry-After及调度来源；CA未提供有效值时仍显示本地间隔。2项transport专项和168项CLI测试、严格Clippy通过，本轮不重新对公网CA下单。

Invalid订单与webroot日志补齐：376项工作区测试通过（88 library、174 CLI、88 storage、14 core、10 protocol、2 validation）；本机和Windows GNU all-targets严格Clippy零warning。loopback CA验证invalid订单顶层problem保存、无顶层error时challenge error补查保存、第二次恢复零CA请求；CLI真实子进程human/JSON展示原始问题说明，不输出resume建议，key/CSR/journal字节不变，离线show仍保留problem。首次invalid的HTTP查询成功不伪装成HTTP400。无problem明确告知CA未提供，不猜实际失败原因。用户ftp.example.com记录只读检查发现order invalid但未存problem，未执行公网刷新或重下单。

Webroot实际文件操作返回FileAction区分Published/Reused/Borrowed/Removed/Retained/Missing，INFO逐项输出绝对路径，DEBUG展示公开URL和配置映射指引（HTTP80入口、可允许HTTPS跳转、避免认证/应用重写）。测试核验不会把借用/替换文件记录为已删除；公开验证材料不涉及私钥。

Webroot终态清理补齐：CA明确invalid时与成功签发共用cleanup_publication，只清理本次拥有且身份/内容未变的文件与所有权凭据。专项覆盖owned正常删除、borrowed保留、changed保留并维持cleanup_pending、replaced同内容不同身份保留；取消后的材料先保留，随后从loopback CA取得invalid才清理，原始418/unauthorized问题、私钥和CSR均保留。工作区377项通过；重构测试fixture后175项CLI及严格Clippy通过。没有自动清理既往用户invalid记录，也没有向公网CA发送新请求。

用户在本轮确认webroot路径已实际成功签发；这是用户提供的真实环境验收记录，与本地loopback测试分开，不据此推断所有反向代理配置或所有平台均已通过。

## HTTP standalone 本地验收（2026-11-12）

本轮 workspace 392项测试通过（ACME88、CLI190、storage88、core14、protocol10、validation2）。新增15项覆盖standalone参数/保存配置、精确Host/path及多域名token、错误方法/请求体/绝对URI/重复Host、超长HTTP头、IPv4/IPv6、端口占用、幂等发布、所有权释放、每连接期限和64条并发上限。Loopback CA真正通过TCP获取挑战内容后才推进签发；已ack后轮询上限→关闭→重新打开申请→恢复监听，不重复newOrder/ack/finalize，续期保留socket定义。取消、总期限和明确invalid均释放端口并保留固定密钥/CSR，原始CA problem不被关闭行为替换。

严格原生及Windows GNU all-targets Clippy、rustdoc、workspace依赖/TLS/生产feature策略及格式/whitespace检查通过。Hyper等组件已存在于依赖树，未新增解析包，只增加直接引用和HTTP/1 server功能；HTTP/2/full等不必要feature由策略拒绝。原生CLI build/help/参数冲突单独验证。此为本地模拟CA/真实socket证据，不代表standalone公网CA或Windows原生运行验收；此前用户报告webroot真实签发成功，与本轮standalone证据分开。

## RFC 错误证据与恢复验收（2026-11-12）

Workspace 399项测试通过（ACME89、CLI191、storage93、core14、protocol10、validation2）。新增错误矩阵覆盖newOrder rejectedIdentifier/unsupportedIdentifier/compound/unauthorized/userActionRequired、ARI409 alreadyReplaced、429 rateLimited、503 serverInternal、未知problem及无problem响应，保存真实HTTP/problem/扩展/子问题/绝对Retry-After；重新打开不发HTTP、不重复下单，固定key/CSR字节保持一致，Order未观测不显示invalid。渲染另验证非标准HTTP400 rateLimited/serverInternal按problem语义展示延后/未确认。

Finalize回归覆盖403 badCSR原状态与重启拒绝、403 orderNotReady先POST-as-GET再ready后重交同一CSR、持续拒绝被max_polls限制；429/5xx/未知错误不解除不确定提交。授权invalid/deactivated/expired/revoked及选中challenge invalid保留problem并离线拒绝恢复，既有valid订单/授权不因旧challenge失败历史而错误阻止下载，无problem终态也保持可诊断。末次边界断言调整后重跑5项storage错误用例和CLI状态渲染用例；严格原生/Windows GNU all-targets Clippy、原生build、rustdoc、依赖/TLS/feature策略和fmt/diff检查通过。

这些均为本地mock与实际存储重启验收，不是公网CA或Windows原生运行证据。不修改用户旧记录；旧记录没有保存的HTTP拒绝原因无法由本地安全还原。错误接入映射及边界见rfc-reference.md的2026-11-12核对表。

Windows CI测试假设核对（2026-11-12）：rcgen在Windows默认输出CRLF，拆分证书编码固定为LF。产物测试显式输入CRLF并检查fullchain字节保留、cert/ca规范LF及私钥一致，不依赖宿主默认换行；历史删除测试通过native Publication移除Unix链接或Windows目录副本，继续断言缺失视图时拒绝清理历史且保留世代/密钥。修订后本地storage93项测试、原生与Windows GNU严格all-targets Clippy通过。Windows原生测试仍需CI运行，交叉检查不作为Windows运行证据。此为测试修订，不单列同版本修复日志。

## CI 跨平台回归（2026-11-12）

Windows runner 报告的两个失败源于测试假设：rcgen PEM 使用平台原生 CRLF，而拆分导出的叶子/CA PEM 由客户端规范编码为 LF；跨平台测试现显式用CRLF fullchain输入，分别断言原始链保留和拆分产物格式。RFC 7468 §2 与ABNF规定解析器须接受CRLF、CR、LF，没有要求生成器必须CRLF。另一失败把Windows `in_use`完整目录副本当成Unix文件链接删除；测试现在调用平台 `Publication::remove` 移除视图，并验证托管世代密钥保留、history范围仍拒绝猜测。

修订后storage93项测试通过，workspace414项测试通过，原生及Windows GNU all-targets严格Clippy通过。Windows目标证据仅为交叉编译/Clippy，不宣称本地原生Windows运行；提交后的GitHub Windows runner仍负责复核这两个环境相关用例。

存储查询回归验证 AND 条件、projection-before-filter、默认完整范围、当前/历史/未完成、无匹配、非法 operation/name，以及 resume 终态排除。裁剪测试刻意损坏无关证书和历史 journal，确保明确名称/当前或精确 operation 不解析范围外资料；完整查询仍报告损坏。账户测试移除私钥后继续查询轻量 metadata，再损坏无关账户，验证精确名称查询不受影响。新增 guard drop 测试验证 Ctrl-C 等待任务被中止；部署 preflight 测试确认后一个路径无效时前一个现有文件不被替换。operation ID 直接使用现有安全随机源，测试验证唯一性和原有格式边界，不把 ID 当成钥匙或授权凭据。

部署子命令重构覆盖 run/add/list/remove 的参数作用域、单个位置证书名称与部署名称选项、旧语法拒绝、成对路径互斥、reload-timeout/max-retries 上下界、脚本缺失证书/目标路径无副作用，以及真实 CLI 添加两条绑定→run 全部/单个→list→remove 的产物/版本不变检查。显式 run 复用现有绑定和检查点，不再通过独立 retry/reset 路径实现；已保存 cert.toml 绑定不需要迁移。

部署 add 的补全测试覆盖：终端默认 default 确认、已有默认名改建议 deploy-N、修改名称、非法/重复名称重试；目录不存在/是文件时重试，reload 引号错误重试，Enter 跳过，取消在持久化前返回。非TTY缺目标路径错误但缺部署名自动生成；随机名称冲突16次上限、并发唯一性、32绑定上限以及无reload的首次发布/续期/精确文件地址均有测试。参数树递归测试验证除用户授权的deploy show双位置参数外，其他命令最多一个业务位置参数。

四种精确路径逐一独立可用，CLI回归穷举全部15种非空组合，核对首次部署和续期后的字节与源文件一致、未指定产物不创建。存储边界覆盖空集合、每一种相对路径及所有重复目标配对；解析测试确认四个选项没有 requires 残留，并分别与 --target 互斥。

部署可靠性回归覆盖打开/发布失败后继续下一目标、历史Deployed与本次execution_error分别报告、自动部署库存损坏时单次/批量退出失败；update只修改指定字段、清除reload、替换目标后不自动执行，非法更新不改配置。权限用例检查Unix默认0600、证书0644/私钥0640、父目录不变、update延后生效与续期沿用；非Unix明确拒绝显式mode。目标所有权测试包括同/跨证书冲突、并发争用、父目录symlink及..别名、托管控制文件保护。

真实测试进程覆盖stdout/stderr成功和退出7、双路各256KiB输出在64KiB截断且继续排空、超时保留部分输出、超时/丢弃future终止后代，以及成功父进程退出后的残留进程清理。JSON事件保留输出和错误且不混入人类日志；PTY实际验证update缺省证书/部署选择和run实时stdout/stderr展示。2026-11-12本地workspace共497项测试通过，另3项仅供子进程/PTY调用的fixture默认忽略；严格all-targets Clippy、rustdoc、Windows GNU all-targets交叉检查、依赖/feature/TLS/import策略及fmt/diff检查通过。Windows进程job原生运行和真实服务reload仍交由对应平台CI/部署验收，不把本地进程测试或交叉编译当作该证据。

新签发交互用例覆盖全部五种方式、裸issue域名和方法补全、webroot目录输入、standalone/TLS-ALPN默认及IPv6自定义地址、显式参数零提示、恢复零提示、错误输入重试、通配符/显式方法配置限定菜单、每步取消、JSON/脚本缺输入无提示且不创建data-dir；实际PTY仅运行补全，不访问真实CA或绑定公网监听端口。

部署show覆盖两个可省略位置参数解析、额外参数/非法名称拒绝；裸命令/仅证书在脚本里都拒绝缺失身份，终端支持两级选择。详情测试覆盖目录四类解析路径、精确文件15种子集、无reload、带空格argv引用、控制字符转义、JSON完整配置、所有保存执行字段。端到端只读测试删除实际证书私钥后仍可show，并验证配置/journal不变、没有发布/进程调用；吊销未确认/已吊销/缺in_use仍可检查，缺绑定报告错误。列表保留摘要与Tips，不主动泄露reload参数；show按显式查看配置的意图展示argv。


部署完整准备边界：存储测试验证全部文件在commit前仍为旧内容、prepare后Drop不发布且清理临时文件、最后文件准备失败保留已有/缺省目标、提交前拒绝期间出现的目录/链接。真实persist失败用例在首次替换后使后续暂存文件缺失，确认部分更新被如实保留、剩余暂存文件释放、重新prepare/commit可修复；权限在暂存文件上先行验证，空CA链仍作为合法空文件发布。CLI使用真实reload子进程检查四个文件与该世代预期内容一致、全部为普通文件且没有暂存残留；覆盖手动部署、续期后自动部署、发布失败零reload尝试及重开存储后显式恢复。测试不替代真实服务或容器验收，不把逐文件提交描述为整组原子切换。

本轮验证：新增7项存储边界用例及1项CLI真实reload子进程用例。`cargo test --workspace --locked -- --test-threads=2` 共505项通过、3项专用fixture默认忽略；严格all-targets Clippy、Windows GNU all-targets交叉检查、rustdoc、格式及import/dependency/TLS/feature策略通过。默认并发首轮既有 `transport::tests::timeout_does_not_retry_mutations` 出现100ms内mock未收到POST的时序失败；该用例单独复跑及上述全仓复跑通过，本轮没有修改transport实现或该用例。没有执行真实CA、容器或服务更新验收。

## PR #2 审查修复与文档发现（2026-11-12）

Review 5868308218基于c203ffc，含16 Major、31 Minor、1 Nitpick。当前工作树已处理47条有效意见；core README的../../docs相对链接正确，未采纳多退一级的建议。Windows掉电持久性采用明确限制契约的处理；build dirty限定为已跟踪修改，未把未跟踪文件检测冒充可靠保证。

账户写入租约改为显式Arc传入，后台保留到写完，无隐藏store租约状态；新增排队阻塞写取消后仍持锁、并发stage同钥、陈旧删除/换钥确认拒绝、nonce失败零keyChange POST及Confirmed断网本地提交用例。签发测试覆盖过期前任续期/恢复、换钥后保留旧挑战材料、明确4xx ack与5xx未知结果分流、不同大小写/空白媒体类型、缺type Problem详情、过时无前任世代拒绝提升，以及Link/Copy恢复边界。批量提交后增加异步等待，确认取消不丢已完成结果；自动部署继承原取消及剩余deadline。

Webroot清理用实际移入私有目录的对象核验身份，替换文件保留；新增目录与硬链接发布后sync。手动确认以真实PTY验证超时与Esc后raw mode已恢复，取消标志与超时分别保留。Reload以真实后代继承管道验证成功父进程退出不会误判超时。构建脚本用临时Git仓库实测packed refs、已有监视路径、重复运行稳定输出、tracked-only dirty和嵌套归档unknown。

当前最终验证：cargo test --workspace --locked -- --test-threads=2，共529项通过、4个专用fixture默认忽略；严格all-targets Clippy、Windows GNU all-targets交叉检查、rustdoc与fmt通过。Python3.13关闭UTF-8模式并把默认编码警告升级为错误时，10项脚本测试通过；文档25页本地链接及import/workspace依赖/TLS/features策略通过。未对真实CA、容器、服务或Windows原生环境验收，未提交/推送或声称CodeRabbit重新通过。

根AGENTS只保留入口与硬约束，具体契约/架构/设计/测试分开；文档发现入口见[文档索引](README.md)与[任务路由](task-routing.md)。新增本地链接校验接入CI，已有带日期验收记录保持历史证据身份，不作为当前契约来源。

## 单次ARI维护周期（2026-11-13）

基于cf0f968之后本轮未提交工作树，新增15项真实存储/loopback测试和4项CLI测试。覆盖到期精确边界、存储侧筛选、未来检查与过期/历史/吊销排除、同CA发现复用、无签名GET、账户离线和证书key/CSR不可用时的元数据更新；相同窗口不重抽、原产物/世代不变、重复运行无请求、缺失Retry-After、非法响应、发现失败与不支持ARI的重查计划。并发及陈旧快照分别验证延后检查、吊销和选用世代变更；锁争用/逐项超时继续其他证书，中途取消保留持久化意图，项间取消保留已完成结果。CLI测试检查显式--run-once、参数边界/配置覆盖/缺省回退、退出码和单份JSON。

`cargo test --workspace --all-features --locked -- --test-threads=2`共619项通过、5项专用用例按原配置忽略；严格原生和Windows GNU目标all-targets/all-features Clippy通过。独立预检feature矩阵、rustdoc、fmt、文档/import/dependency/TLS策略及11项Python脚本测试通过。实际CLI临时空库存JSON输出和帮助页通过。以上为macOS本机与loopback证据，Windows仅交叉检查，未运行公网CA、原生Windows或实际cron；未安装定时任务。

本轮服务边界集中与命令调整：维护层只调度，ARI发现/缓存/延期归`renewal::refresh::RefreshCycle`，GET/重试/保存复用`RenewalService`。另增4项服务边界测试、2项CLI帮助/样式测试及1项共享表格测试：验证成功只读一次、失败不重复写、相同建议无新信息只保存意图、保存失败的副作用顺序，以及发现期间过期不再GET。`daemon run-once`、原生`daemon help [run-once]`与cron帮助已实际执行，证书/部署/批量续期/维护共用表格样式。

自动续期阶段新增准入：storage以类型化查询筛选当前、到期、完成且未吊销证书；CLI只准入webroot/standalone/tls_alpn，并将manual DNS/HTTP作为显式跳过。复用现有renew事务和签发后的部署hook。测试包含五种验证实现的准入矩阵和storage续期精确边界。跨进程测试启动两个独立Rust test子进程模拟daemon候选选择与前台renew，共用同一根目录和账户/证书外置锁；断言仅产生一个固定续期operation、两方拿到相同ID且旧in_use保留。此测试验证存储事务并发契约，不代表两个完整公网签发流程的端到端CA验收。

输出一致性回归：空 daemon 周期只返回一条`No ARI refreshes or automatic renewals were due.`，不显示阶段日志或表格；`cert renew --all`空库存不生成表头。daemon ARI逐项状态只由最终表格呈现，只有存在ARI候选时显示一个阶段开始消息；签发/部署长事务保留实时进度。

最终全仓单元测试626项通过、5项按原配置忽略；本轮调整后的续期/core相关22项及过期发现用例复跑通过。全仓命令末尾doctest首次出现依赖加载E0463；停止交错构建后串行`cargo test --workspace --all-features --doc --locked`通过。严格原生/Windows GNU all-targets/all-features Clippy、rustdoc、fmt、文档/依赖/import/TLS策略及11项Python测试通过；没有公网CA、原生Windows或实际cron验收。


## DNS Persist 草案-02本地验收（2026-11-14）

基线为`91c0ad9`上的本次工作区改动，平台为macOS原生Rust 1.99.1。规范、CA部署差异及未实现的可选参数统一见[RFC参考](rfc-reference.md#dns-persist-草案实现2026-11-14)，本节仅记录验收边界。

纯材料/方法能力/快照回归与真实CLI solver + 文件journal + loopback CA集成回归，覆盖：§10.2实际SHA-256字节向量、域名/精确账户URL绑定、不公开明文URL、通配符policy、issuer范围/规范化/数量、无token、旧字段拒绝、缺失/非法hash prefix在newOrder前失败、多字符串TXT及RDATA上限；首次`--yes`仍返回待办、恢复固定CSR/私钥且不另建订单、签名空payload账户证明、账户重定向/错误/非valid状态拒绝、ack字段变化不重放；长期记录不进cleanup、换钥后无人值守复用、prefix变化重新要求人工确认、账户URL变更拒绝复用，以及CA跳过新challenge时快照保留和裸域/通配符scope分别更新。

整洁度重构后的回归覆盖四种具名材料的独立构造、IDN/域名长度/通配符/错误thumbprint，方法能力和ack身份穷尽矩阵；授权准备显式传入时间，四种方法均测试到期前1纳秒、相等和到期后1纳秒；issuer数量10/11、issuer名253/254字节、DNS owner带前缀253/254字节、TXT字符串254/255/256字节及总RDATA精确上限。临时材料与长期材料使用同一个计数solver，断言restore/cleanup调用和完成提示按生命周期区分；混入临时材料、错配方法、重复快照、改变scope或取消都不能跳过确认或产生重复ack。

TXT检查另用注入的loopback DNS resolver验证DNS-PERSIST-01输入与单RR片段拼接，未执行公网传播或DNS写入。发布solver不隐式启动DNS预检，CLI通过统一建议性装饰器注入；关闭预检的feature组合仍可执行DNS Persist。

验证命令：

```sh
cargo test --workspace --locked
cargo test -p aster_acme_cli --locked dns_persist
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
cargo doc --workspace --no-deps --locked
python3 scripts/check-precheck-features.py
python3 scripts/test-confirmation-terminal.py
python3 scripts/check-doc-links.py
```

账户换钥场景在本地更换匹配的账户记录/签名器，验证持久TXT复用；真实CA的旧钥保留、实际DNS记录及公网CA签发仍需另验。此次只读查询Let's Encrypt生产/staging directory用于确认元数据差异，未创建公网订单、发布DNS、吊销证书或改动外部服务；未以本机结果声称Linux/Windows原生验收或远端CI通过。


## 账户与证书密钥吊销验收（2026-11-14）

基线为`27ed6d2`之后的本轮工作区，macOS原生Rust 1.99.1。直接阅读RFC8555原文§6.2/§6.4/§6.5/§7.6，具体映射见[RFC核对](rfc-reference.md#9-证书私钥吊销原文核对2026-11-14)。没有公网吊销操作。

库专项使用独立RevocationSession和loopback CA，验证账户kid/证书jwk互斥、nonce/精确URL/叶子DER/reason、独立验签、EC P256/P384/P521、Ed25519/RSA实例、公钥/账户/目标错配、坏/截断/超限证书、缺端点/nonce、签名失败、意图保存失败、取消前后、badNonce重签、明确拒绝/429、5xx/非Problem/意外2xx、调用方丢弃、确认保存失败以及切换签名身份后保留原pending。共享密码学测试对全部八种KeyAlgorithm验证SPKI→JWK及截断/尾随DER拒绝。

CLI/文件集成回归使用生产preparation事务和真实journal：删除整个账户目录仍可certificate-key吊销且不重建账户；账户签名缺证书私钥/CSR/manifest时仍可吊销过期证书；证书密钥模式同样不依赖CSR/manifest且接受过期目标；确认缺失、缺钥、错配钥、恶意链接、文件替换、租约争用和已确认重复调用均覆盖。持久化pending重开后保持目标和原因，以alreadyRevoked确认；人类/JSON展示实际签名身份和目标指纹，文件及in_use保留，ARI/续期资格正确停用。

首次CLI专项发现账户签名器在已持账户租约内重新取锁，已按现有模式改为先取得签名器，再持锁重验账户并进入证书租约；修正后专项通过。纯模拟CA响应覆盖优先级测试也已修正，未将fixture问题作为产品行为修复条目。当前schema对旧pending/confirmed缺目标绑定的记录不自动迁移或猜测。

验收命令：`cargo test --workspace --locked`、严格Clippy、独立feature矩阵、rustdoc、fmt、导入/依赖/TLS/文档链接策略及脚本单测。远端CI、原生Linux/Windows、真实CA吊销与硬件签名器仍单独验收；嵌入式外部证书会话与任意文件CLI导入范围不同。

最终本地结果：全workspace测试713项通过、0失败、10个专用fixture按配置忽略（包括由父测试显式调用的跨进程fixture）；严格Clippy、八组独立feature构建及关闭预检依赖图检查、rustdoc、fmt、11项Python单测和各策略检查通过。PTY另实际跑完10个原生inquire/取消/期限/终端恢复场景；`cargo run -p aster_acme_cli -- cert revoke --help`确认两种`--sign-with`及整体期限参数与实际解析一致。外部自动化workflow与并行改动保留，不作为本功能Rust验证范围的交付结论。


## DNS预检初始化诊断（2026-11-14）

在上述吊销实现及并行自动化工作区基础上，针对用户实际日志中的CAA/TXT初始化失败补齐诊断。调查时读取macOS动态DNS配置并独立复现Hickory 0.26.3对带`%en0`的DNS地址返回`failed to parse nameserver address: invalid IP address syntax`；本轮不对上游兼容问题做vendor、patch、过滤地址或回退DNS。

回归测试注入相同配置错误，验证共享初始化入口保留底层source且不继续build，构造阶段错误与配置读取分开；CAA报告每个SAN保留相同原因，未广告caaIdentities是独立原因；Runner保留配置错误并继续其他输入。CLI验证警告包含阶段/具体原因，普通失败仍允许CA验证，取消/整体期限返回中断，人类输出转义换行/ANSI，JSON模式不输出人类诊断。原有TXT与CAA loopback查询测试保持通过；无公网订单、DNS写入或吊销操作。

最终本地验证：全workspace测试721项通过、0失败、10个专用fixture按原配置忽略；严格Clippy、独立feature矩阵、rustdoc、fmt、文档/import/dependency/TLS策略和11项Python单测通过。未升级Hickory，根Cargo.toml/Cargo.lock未变；未重新申请或吊销公网证书。


## ADPP 外部 DNS 自动发布本地验收（2026-11-14）

范围：基于 `244c40b` 的本轮未提交工作区，macOS / Darwin 27.0.0 arm64。本记录证明本地实现与受控mock/loopback行为，不代表该HEAD本身已经包含改动，也不是公网DNS/CA或其他原生平台验收。

- `cargo test --workspace --locked`：主单元测试套件合计 **766 passed、0 failed、10 ignored**。统计排除主测试内部再次启动的子fixture结果，避免重复计数。另有两个harness-free真实子进程契约可执行测试通过，分别覆盖ADPP与公共进程runner。
- 新增覆盖：冻结CNAME路由、恰好8跳/超深/循环/zone标签边界、传播取消与期限、同owner多TXT与分片；ADPP关联ID/action/逐记录集合、必填字段/重复键/错误码/回执长度与TTL/批次数上界、部分失败和自定义值直接回显脱敏；并校验RFC全部7个JSON示例与wire类型一致。
- 真实本地进程覆盖：不继承ENV、并行排空stdout/stderr、超量输出、非UTF-8字节捕获、完整stdin与断管、启动失败、启动前/启动后取消、期限、非零退出。现有reload回归继续验证本地Unix进程组、继承pipe的后代终止与流式UTF-8处理；Windows Job Object沿用原机制，但本轮没有Windows原生运行证据。
- loopback CA覆盖：路由保存失败时零DNS写入；回执保存失败时零ack；provider响应丢失后重用同一publication ID及路由，零重复newOrder/DNS创建；取消传播前保存回执；精确预存TXT保留；清理失败保留已签发证书，离线重试无CA调用；provider限流下限跨resume保留。
- 可选zone策略与maintenance补充：省略或空allowed_zones默认允许全部合法发布域，非空列表限制最终TXT owner，`--clear-zones`可清除；覆盖跨域CNAME默认放行、显式限制仍拒绝、Profile缺省字段及CLI添加/清除限制。daemon准入回归纳入dns_external，续期后统一部署入口实际发布新一代fullchain/私钥的测试通过。
- Profile与CLI覆盖：独立私有TOML、敏感Debug与人类/JSON视图、原子失败不抹掉custom、坏版本/名称/zone/路径/尺寸/权限/链接拒绝、registry共享租约与引用事务拒删，以及`registry` Profile名称不与锁载体冲突。`provider --help`已用真实CLI入口核对六个子命令。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all --check`、`RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked`通过。独立feature矩阵通过；关闭预检的库不引入Hickory，CLI external DNS独立使用resolver。workspace/import/TLS/生产feature策略、12项Python测试、workflow concurrency/path契约、本地文档链接及`git diff HEAD --check`通过。

没有读取或写入真实DNS凭据、修改系统DNS、调用公网provider API、新建staging订单或执行证书吊销。未执行Linux/Windows原生测试，未vendor、patch或升级Hickory。真实provider/域名/CA staging的发布、续期、预存TXT保留、故障恢复和清理仍需分别验收；RFC维持Accepted，不将本地实现状态冒充Implemented验收。

## ADPP 验收证据边界

[RFC 0001 的九个验收项](rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md#acceptance-gates)区分实现、离线验证及真实互操作。下列命令不使用运营凭据：

- `cargo test --locked -p aster_acme_dns_adpp --all-targets`：协议字段、关联与逐项结果、敏感值脱敏、进程退出、限额、取消和期限。`tests/process.rs` 是独立进程测试，不能只看库测试数。
- `python3 -m unittest discover -s examples/dns-providers/tests`：示例的模拟 API、重复 present、部分失败、预存 TXT 和精确清理。`cargo test --locked -p aster_acme_cli dns_provider` 按具体适配器检查回执保存和重启；原生后端测试不能单独证明外部进程互操作。
- 下节的历史验收证明当时的 Cloudflare 示例、通配符与同 owner 多值及权威 NS 清理，不代表当前版本已经在真实 DNS 和 staging CA 上复测。复核时应记录代码版本和环境，分别核对发布时的 DNS 观察、CA 验证结果、清理后的权威 NS 查询和未关联值保留；记录不得包含密钥、凭据或 `provider_custom`。未获明确授权不得运行公网写操作。

## Cloudflare ADPP 实测staging签发验收（2026-11-16）

来源为用户终端执行记录，与本页 loopback/本地证据分开。环境：macOS，`test.849239.xyz` 托管于 Cloudflare，Let's Encrypt staging directory，一方示例 provider `examples/dns-providers/cloudflare_adpp.py`（标准库 Python，`/usr/bin/python3` 绝对解释器直执行），Profile `cf-test`，证书 `cf-e2e`，SAN 为 `test.849239.xyz` 与 `*.test.849239.xyz`。

2026-11-15 21:09–21:10 UTC 实际完成完整链路：staging 订单创建 → 两条 DNS-01 要求（apex 与 wildcard 共用同一 owner，多值并存）→ provider `present` 发布、准备到本地可见共 10 秒 → challenge ack → CA 验证 valid → finalize → 链下载/校验 → in_use 保存。两域名的建议性 CAA 预检各超 5 秒以 WARN 未知继续，CA 正常接受，符合建议性语义。

清理验收：签发成功后在 zone 权威 NS 查询 `_acme-challenge.test.849239.xyz` 的 TXT 为空，终态自动清理无残留；一方 Cloudflare provider 的 present→传播→CA 验证→精确清理在真实环境闭环。

本轮未覆盖：provider 中断后同 publication_id 恢复对账、preexisting TXT 保留、dns_external 续期、CNAME 委派、生产 CA、其他 DNS provider 与 Linux/Windows 平台。

## 可靠性与边界回归（2026-11-18）

本轮基于 `783ab39` 的工作树验证，环境为 macOS。DNS 传播策略保持原行为，`aster_acme_dns` 和 `aster_acme_dns_resolver` 与该基础 revision 完全一致。

- `cargo test --workspace --all-targets --locked -- --test-threads=2`：主套件 **901 passed、0 failed、10 ignored**；计数排除主套件再次启动的子 fixture，ignored 均为独立子进程或 PTY 入口。
- 新增或扩展边界覆盖：首次明确吊销拒绝与已有不确定结果、408/429 后 ack/finalize 保留提交和等待期限、暂时性状态优先于 Problem 名称；单证书 refresh/读回双重失败保留两种原因且继续后续证书；部署部分失败、发布后内容/身份/链接/权限/目录变化、空 CA 链、000/仅写模式、路径失效阻止配置和执行、恢复与别名冲突；TTL 缺省/上下界、厂商 clamp、配置更新和丢响应恢复不改已保存 TTL；daemon 流式/独立 JSON 一致性与既有输出快照。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all --check`、`cargo doc --workspace --no-deps --locked` 通过；`scripts/check-precheck-features.py` 独立编译和测试可选组合，并验证空 validation 生产依赖不包含 Tokio/tokio-util/Hickory。
- 原生 PTY：Provider 29 场景、确认输入 18 场景通过。workspace/import/TLS/生产 feature 策略、本地文档链接与 `git diff HEAD --check` 通过；使用 `scripts/requirements.txt` 的隔离 Python 环境运行脚本单元测试，14 项通过。

协议分类和 TTL 范围已核对 RFC 原文，依据见 [RFC 核对](rfc-reference.md#请求结果和-ttl-原文核对2026-11-18)。未执行 Linux/Windows 原生验收、真实公网 DNS/CA mutation 或整机掉电测试；逐文件部署仍不保证整组原子切换或核验后外部修改隔离。

## IP 标识符真实 CA 验收（2026-11-20，分支 `feat/rfc8738-ip-identifiers`）

Let's Encrypt 生产环境（acme-v02），单一公网 IPv4 标识符（地址属运维信息，不记录于此），`--profile shortlived`：

- HTTP-01 standalone（80 端口）与 TLS-ALPN-01 standalone（443 端口）两条路径均完成真实签发：newOrder 携带 `type=ip` 标识符与 profile，CA 广告列表含 classic/shortlived/tlsserver，CAA 预检对 IP 输出"不适用"，授权/finalize/下载/校验/落盘全链路成功。
- 签发产物人工核验：SAN 为 critical 单一 `iPAddress`，subject 为空（shortlived 无 CN/SKID），EKU 仅 serverAuth，有效期 6 天 16 小时（约 160 小时），私钥与叶子公钥一致，两份串号互异。
- 信任链人工核验：leaf → LE YE1 → Root YE（cross-signed）→ ISRG Root X2，对 macOS 系统信任库（含 ISRG Root X2 锚）`openssl verify` 通过。
- ARI 续期窗口已生成（约 3 天后）。本地 loopback 验收（签发/恢复/续期/取消/跨进程租约）与本记录分开：本地证据在 flow 测试与 profiles 流程测试。
- 环境注意：`openssl verify` 默认 CApath 不含 macOS 钥匙串锚，需显式 `-CAfile` 导出的系统锚；浏览器/curl 使用系统锚时正常信任。

## PKCS#12 部署验收（2026-11-21，#55）

本轮为 `a129569` 上的未提交工作树，环境 macOS arm64。库 `aster_acme` 无修改，PKCS#12 只扩展 CLI/storage 的材料与发布 adapter；目录模式仍是 PEM 四件套。

- `cargo build --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all --check` 通过。
- 最终 `cargo test --workspace --locked -- --test-threads=1`：主套件 **1078 passed、0 failed、13 ignored**，不重复统计主套件启动的两个 storage 子 fixture。PKCS#12 覆盖 OpenSSL 固定 MAC KDF 向量、Python hashlib PBKDF2 向量、多块派生、空/整块 CBC padding、独立逆 CBC 解密与输入 PKCS#8 相等、DER bags 和 friendlyName/localKeyId、正确/错误密码 MAC、随机 salt/IV、env/file 来源和权限拒绝。CLI 覆盖 add/update/run、env 子进程与空值、密码文件、续期后自动发布、无来源非交互错误和禁止自动重试、瞬时 override、JSON 发布路径事实、配置/报告不含密码、准备失败不改 PEM/p12，以及密码文件与所有部署目标的冲突。
- `python3 scripts/test-deployment-terminal.py`：4 场景通过，确认密码隐藏输入/二次确认、Ctrl-C 后终端恢复和取消状态、JSON 在 TTY 上不提示、add 不提示密码。该子 fixture 在普通套件中仍标记 ignored，由 Linux/macOS CI 的 Python PTY 驱动启动；coverage 任务额外在 LLVM 插桩环境中执行同一驱动，再导出合并报告。
- workspace 依赖、Rust import、TLS backend、production features、文档本地链接及 `git diff HEAD --check` 通过。`bun --bun run docs:build` 构建 41 页并通过站内链接检查；直接 `bun run docs:build` 使用的本机 Node 22.17.1 低于 Astro 要求，改用现有 Bun runtime 完成构建。

本地 CodeRabbit 审查后的补充回归覆盖：密码文件无 LF 时保留末尾 CR、非整块密文拒绝、密码不可读时先保存新世代待办并在来源恢复后由 daemon 补部署、失效密码目录不阻断可证明无关的 PEM 目标、同绑定及跨绑定两个方向的文件身份冲突、0200/0000 目标无需读权限的重复部署，以及过时世代/缺失绑定/不确定 reload 的零写入拒绝。Windows storage all-targets 交叉检查通过；这不代表 Windows 原生运行验收。依赖采用已发布的 Forge HTTP/utils/panic alpha.3 和 process alpha.4；严格 audit 在最新 RustSec 数据库下通过。默认并发曾触发既有吊销 100ms 计时测试，之后一次复跑触发未修改的账户零 POST 断言；账户测试单独复跑及上述最终单线程全量通过，不将首次失败记作通过。

OpenSSL 4.1.0 手动互通（不加入自动化依赖）：通过临时测试 fixture 调用实际 bundle builder，使用 rcgen 测试证书、PKCS#8 与 ASCII/中文 BMP 两种虚拟密码生成 p12，随后删除临时 fixture。两种密码均通过 `openssl pkcs12 -info -noout` 的 MAC 检查；解出的叶证书 DER 与原 DER、解出的私钥 PKCS#8 与原 pk8 均逐字节一致；错误密码返回非零及 `Mac verify error`。重复验收可用 CLI 已发布 bundle，在私有临时目录中执行：

```sh
(
set -eu
umask 077
P12_CHECK_DIR=$(mktemp -d)
trap 'rm -rf -- "$P12_CHECK_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
openssl pkcs12 -in /path/to/certificate.p12 -passin file:/path/to/password -info -noout
openssl pkcs12 -in /path/to/certificate.p12 -passin file:/path/to/password \
  -nocerts -noenc -out "$P12_CHECK_DIR/key.pem"
openssl pkcs8 -topk8 -nocrypt -in "$P12_CHECK_DIR/key.pem" \
  -outform DER -out "$P12_CHECK_DIR/key.pk8"
cmp /path/to/generation/private-key.pk8 "$P12_CHECK_DIR/key.pk8"
openssl pkcs12 -in /path/to/certificate.p12 -passin file:/path/to/password \
  -clcerts -nokeys -out "$P12_CHECK_DIR/leaf.pem"
openssl x509 -in "$P12_CHECK_DIR/leaf.pem" -outform DER -out "$P12_CHECK_DIR/leaf.der"
openssl x509 -in /path/to/generation/fullchain.pem -outform DER -out "$P12_CHECK_DIR/original.der"
cmp "$P12_CHECK_DIR/original.der" "$P12_CHECK_DIR/leaf.der"
# 必须失败，并报告 MAC 验证拒绝；这里只使用虚拟错误密码。
if openssl pkcs12 -in /path/to/certificate.p12 -passin pass:wrong-test-password -info -noout; then
  echo 'Unexpected success with an incorrect password' >&2
  exit 1
fi
)
```

以上证明本地编码、密码处理与 OpenSSL 互通；未运行 Linux/Windows 原生验收或 Java/IIS/其他消费端导入，不宣称服务已加载。JSON 的 `pkcs12_path` 表示本次文件发布成功，reload 和服务健康仍是独立结果。

### PR #57 本地覆盖率与 review 补充（2026-11-21）

基于 `b75315b` 的未提交工作区，macOS arm64。`cargo llvm-cov --workspace --all-features --locked --no-fail-fast --no-report -- --test-threads=2` 主套件 **1087 passed、0 failed、13 ignored**；随后在相同插桩目录执行五项 PTY 场景（隐藏输入/确认、取消、JSON、add、纯 PEM 不提示），以独立 shell 导出合并 LCOV。严格 workspace/all-targets Clippy、Windows GNU CLI/storage all-targets 交叉检查、14 项 Python 单测、actionlint、文档/依赖/import 检查通过；Windows 仅交叉检查，不代表原生运行。

覆盖率将 LCOV 可执行生产行与固定基点 `a129569` 到本地工作树的 diff 相交：**651/685 = 95.03650%**，34 行未覆盖。对同一基点和已推送 `b75315b` 的 CI LCOV 复算为 **598/659 = 90.74355%**，与 Codecov 的 61 行一致。密码提示、来源展示、取消退出状态的新增行已覆盖；剩余主要为 RNG/DER/HMAC 失败、后台线程 JoinError、读取中增长的文件上限等保护分支。本地结果未上传，不表示远端 Codecov 已更新。

Review 补充验证：外部密码文件允许空格/中文文件名和 root 所有父目录，但仍从不跟随最终链接的已打开句柄验证文件权限、所有者、硬链接数和 4096 字节上限；缺失、超限、不安全文件和特殊条目拒绝读取。身份冲突比较观察最终目录项自身，不跟随链接；其他绑定的链接/特殊目标仍被其发布校验拒绝，独立密码绑定继续部署。无法读取身份的错误仍失败关闭，并有超长文件名的零写入回归。

### 续期更换证书密钥算法（#72，2026-12-16）

`cert renew -k/--key-type` 新增密钥算法覆盖：与当前 in_use 算法不同时不等续期时间立即生成新世代（`cert.toml` 的算法改为晋升时更新，见下文 47 方案 B 记录）；同算法仍按原到期判断。存储测试覆盖：显式换算法立即签发新世代并保留旧世代产物/记录（旧世代仍可按原算法 `open`）；重复同请求恢复同一未完成世代不重复生成；不同算法的未完成续期被拒绝、同算法恢复；陈旧 `in_use` 拒绝；同算法请求（显式给出相同值）保持 `NotDue` 无副作用；完成后 `in_use` 切换且后续普通续期继承新目标算法，历史记录保留各自算法；篡改 journal 的算法仍按材料校验失败关闭。CLI 测试覆盖参数解析（8 种算法、未知/非法值拒绝、`--all` 与 `-k` 互斥）、入口端到端（未到期普通 renew 仍 NotDue，`-k` 立即创建 P-384 世代、不可达 CA 时保留新世代、重复恢复、异算法拒绝、旧 `in_use` 材料不变）及续期启动日志（同算法仅显示新算法，换算法显示 `with <new> (previous: <old>)`）。测试仅使用 loopback/不可达地址，不访问真实 CA。

PR #74 review 修复（基于 `e974297`，macOS arm64 / Darwin 27.0.0，Rust stable 1.100.1）：换算法改为与 `--now` 同一续期准入，存储新增覆盖：换算法遇到 pending 吊销、CA Retry-After 未到期、上次结果未知时分别返回 `RevocationUncertain`/`CaBackoff`/`Uncertain`，且不推进 `cert.toml`、不生成新世代；同算法带 `--now` 立即创建新世代；异算法未完成续期按 `AdmissionError::KeyAlgorithmConflict` 变体断言。CLI 入口用 `renew web -k ecdsa-p521 --now` 断言冲突变体且 in_use 的 `renewal_retry` 不变。三个变异（去掉 CLI 失败记账排除、换算法跳过准入、换算法时忽略 `--now`）各自只被对应断言抓住。命令：`cargo fmt --all --check`；`cargo clippy --workspace --all-targets --locked -- -D warnings` 及 `--all-features`；`cargo test --workspace --locked -- --test-threads=4` 共 **1202 passed、0 failed、16 ignored**；`RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked`；`scripts/check-{workspace-deps,rust-imports,doc-links,tls-backend,dependency-features,iana-acme-errors,github-automation-workflows}.py` 与 `scripts/tests` 单测；文档站 `bun run docs:build`。未运行 `check-precheck-features.py` 和 PTY 驱动（本轮未改相关 crate/终端路径，由 CI 覆盖）；Linux/Windows 原生同样由 CI 覆盖。全部仍为 loopback/不可达地址，不访问真实 CA。

47 方案 B（基于 `e307ffb`，同平台与工具链）：`cert.toml` 的 key_algorithm 改为在新世代晋升为 in_use 时与 in_use 同一次写入，删除生成前的定义推进。存储测试覆盖：`-k` 后中断、再以不带 `-k`、不带 `--now` 的 renew 恢复的仍是 P-384 世代；晋升前 `cert.toml` 仍为 P-256，晋升后为 P-384，后续普通续期继承 P-384；loopback CA 在 finalize 以 `badCSR` 拒绝 P-384 CSR 后，该世代记录 `finalize_rejection` 不再被恢复，`cert.toml` 与 in_use 不变，失败按 CLI 同样记入 in_use 的 `renewal_retry`，退避结束且 in_use 到期后 daemon 的到期查询选中它，不带 `-k` 的计划续期新建 P-256 世代。CLI 入口另以不带 `-k` 的 `renew web --now` 恢复同一 P-384 世代。变异：把定义写入挪回生成材料前，四个测试在各自的 `cert.toml` 断言上失败；删掉晋升时的写入，晋升后断言失败。随后把“换算法视为提前请求”和 `KeyAlgorithmConflict` 判定移入库的 `renewal::admission::request/existing`（存储只传参），库测试覆盖同算法 NotDue、异算法 Start、Pending 吊销仍拒绝、子世代同算法或不指定时恢复、异算法冲突；CLI 测试覆盖 badCSR 提示按续期/首次签发区分。变异：库里忽略请求算法、跳过冲突判定、带 `-k` 时丢弃 `--now`、提示不区分续期，各自被对应断言抓住。命令同上一条：fmt、clippy（默认与 `--all-features`）、`cargo test --workspace --locked -- --test-threads=4` 共 **1203 passed、0 failed、16 ignored**、rustdoc、上述 `scripts/check-*.py` 与 `scripts/tests`、`bun run docs:build`；未运行项同上。

### 挑战监听双栈与重绑（#157、#158、#161，2026-12-25）

macOS arm64、Rust stable 1.101.0 / MSRV 1.99.1。共享 listener 对通配地址（`0.0.0.0`、`[::]`）展开独立 IPv4 与 IPv6 socket，IPv6 强制 `IPV6_V6ONLY`；两个可用地址族都在调用方获准确认挑战前完成绑定，其余绑定失败中断并释放已绑定 socket，宿主缺失的地址族跳过。绑定决策与端口传递通过注入预绑定 socket 的工厂单测覆盖，不依赖宿主 IPv6；缺失地址族按 ErrorKind 与平台原始 `EAFNOSUPPORT`（std 归为 `Uncategorized`）识别；真实 loopback 用例断言双栈可达且 IPv6 socket 的 `only_v6` 为真。Unix `TcpSocket` 显式设置 `SO_REUSEADDR`，连接关闭后立即在同地址重绑成功，standalone 与 TLS-ALPN 共用该路径。Loopback HTTP 边界新增测试固定 `AcmeUrl` 只接受数字 loopback 明文（`127.0.0.0/8`、`::1`），`insecure.example`、`localhost` 与其他 IP 一律拒绝；`TransportOptions::allow_loopback_http` 文档注明强制点在 `AcmeUrl`。变异检查：关闭通配展开、去掉 `v6_only` 标记、跳过显式 `set_only_v6`、错误分支吞掉真实绑定失败、去掉端口 0 复用、只接受首个 listener、把地址族不可用误判为普通错误、去掉原始 `EAFNOSUPPORT` 识别、去掉 `SO_REUSEADDR`，各自被对应断言抓住。命令：`cargo test --workspace --locked` 共 **1560 passed、0 failed、16 ignored**；`cargo +1.99.1 clippy --workspace --all-targets --locked -- -D warnings` 通过；stable 1.101 的 workspace clippy 仅命中主干既有的 `aster_acme_cli_storage` `clippy::ifs_as_logical_ops`（本 PR 未改该文件），排除该 lint 后通过；`cargo fmt --all --check`、`scripts/check-{workspace-deps,rust-imports,test-cfg,file-length,tls-backend,dependency-features,doc-links,iana-acme-errors}.py`、`scripts/check-precheck-features.py`、`bun run docs:build` 通过。`scripts/check-github-automation-workflows.py` 因本机缺 PyYAML 未运行；`scripts/tests` 仅因同一缺 PyYAML 的导入错误失败。未运行 Pebble e2e 与公网 CA 验证。
