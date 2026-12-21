# 测试与验证入口

先沿[任务路由](task-routing.md)选择相关测试。常规测试使用临时目录、loopback和mock；公网CA/真实服务操作单独验收，不把交叉编译当原生运行。

## 常用命令

进程生命周期机制的完整平台边界测试位于 AsterForge：`cargo test --locked -p aster_forge_process --all-targets`，Linux/macOS/Windows CI 原生执行。ACME 侧运行 `cargo test --locked -p aster_acme_dns_adpp --all-targets` 验证协议错误、清理失败优先级、启动前/后取消与副作用分类；CLI 的 `commands::cert::deployment::reload::tests` 验证清理不确定不会变成成功或自动超时重试。macOS 的保守清理失败边界见[运行时设计](design/runtime.md#reload进程)。

```sh
cargo test -p aster_acme_cli_storage --locked issuance::deployment
cargo test -p aster_acme_dns --locked
cargo test -p aster_acme_dns_builtin --all-features --locked
cargo test -p aster_acme_cli --features dns-aliyun,dns-tencent-cloud,dns-huawei-cloud --locked signed_
cargo test -p aster_acme_dns_http --locked
cargo test -p aster_acme_cli_storage --locked provider_publication
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
cargo doc --workspace --no-deps --locked
python3 scripts/check-workspace-deps.py
python3 scripts/check-rust-imports.py
python3 scripts/check-test-cfg.py
python3 scripts/check-file-length.py
python3 scripts/check-tls-backend.py
python3 scripts/check-dependency-features.py
python3 -m unittest discover -s scripts/tests
python3 scripts/check-doc-links.py
python3 scripts/check-precheck-features.py
```

共享开发机资源紧张或计时测试受调度干扰时可用 `-- --test-threads=2`；记录实际失败和复测，不能把首次失败抹掉。CI矩阵以.github/workflows/ci.yml为准：仅 `main` 的 push 和目标为 `main` 的 PR 触发；同一 PR 或同一分支的新运行取消旧运行，避免功能分支同时运行 push/PR 两套检查。

Pebble 端到端层需要 Docker，默认测试集不编译它：`cargo test -p aster_acme --features test-support --locked --test pebble` 起 Pebble 容器走真实 TLS 与 ACME 协议（场景与边界见[签发测试](issuance-testing.md#pebble-端到端集成层2026-12-22)）；macOS 本机 Docker 的 socket 不在默认路径时以 `DOCKER_HOST=$(docker context inspect --format '{{.Endpoints.docker.Host}}' | head -1)` 运行(context 输出自带 `unix://` 前缀)，无 Docker 的环境自动跳过。CI 由独立 `e2e-pebble` workflow 可选执行，不进合并闸门。

容器镜像在本地实际构建运行：`docker build -f docker/Dockerfile --build-arg ASTER_BUILD_REVISION=$(git rev-parse HEAD) -t aster-acme:dev .` 后，`docker run --rm aster-acme:dev version` 应报告该 revision；`docker run -d --name aster-acme-check aster-acme:dev` 后用 `docker exec aster-acme-check version`、`docker exec aster-acme-check cert --help` 验证子命令 shim，结束后 `docker rm -f aster-acme-check`。compose 示例用 `docker compose -f docker/docker-compose.yml config` 校验 schema。发布流水线的 cosign/SBOM/manifest 组合由 AsterDrive 规范约束，本地不重放。

证书报告的字节级回归用例位于 `crates/aster_acme_cli/src/commands/cert/render/tests/contract.rs`，快照以模块拆分前的 `26ef130` 为基线，#86 只更新九组 JSON 中的签发字段，文本、颜色和退出状态未改，覆盖文本、颜色和 JSON 输出以及对应退出状态；ActionRequired 文本提示有意追加精确 `--operation`，对应两项基准已定点更新。预期路径仅按宿主路径分隔符适配，不修改实际输出；报告有意变更时应先核对 [CLI 契约](cli-contract.md)，不要在结构重构中重新生成快照掩盖差异。

覆盖率由 CI 的 Linux `coverage` 任务收集：先用 `cargo llvm-cov --workspace --all-features --locked --no-fail-fast --no-report` 运行普通测试，再在相同 `CARGO_TARGET_DIR` / `CARGO_LLVM_COV_TARGET_DIR` 中追加账户、PKCS#12 与证书链 PTY 数据，最后以独立步骤运行 `cargo llvm-cov report --lcov --output-path coverage/rust/lcov.info` 导出合并报告，发布摘要并上传 Codecov（flag `rust`）。本地复现需先`rustup component add llvm-tools-preview`并安装`cargo-llvm-cov`；`coverage/`输出不入库。

## AsterACME RFC 与双语文档

`python3 scripts/check-doc-links.py` 同时检查 [RFC 登记](rfc/README.md)与中英文页元数据。`python3 -m unittest discover -s scripts/tests` 覆盖缺页、登记错误和状态漂移。在 `docs/` 运行 `bun install --frozen-lockfile`、`bun run docs:build` 检查实际页面和站内链接。外部引用、提案批准与实施证据仍需评审。

`python3 scripts/check-precheck-features.py` 检查工作区依赖方向和独立 feature，包含存储的无默认 feature / `clap`、CLI 单独 `precheck` 和各厂商组合。它还用 `cargo test --locked -p aster_acme --no-default-features --example embedded_issuance` 实际运行嵌入示例测试。单独的 workspace 默认测试不会执行示例里的测试函数。

## S2 签发与账户状态机

`cargo test --locked -p aster_acme_core -p aster_acme -p aster_acme_cli_storage -p aster_acme_dns --lib -- every_refresh_attempt every_predecessor_barrier every_confirmation_consumes every_dispatch_preserves` 覆盖 ARI 50 格、续期退避 20 格、删除确认 24 格、DNS 派发 20 格。先修改独立预期，再加 `ASTER_ACME_UPDATE_ISSUANCE_TABLES=1` 运行同一命令并审查生成表。文件回归见 `issuance/tests/{retry,removal_recovery}.rs`，HTTP 失败重查与取消边界见 `renewal/tests.rs`。

`cargo test --locked -p aster_acme_core --lib every_` 对照独立迁移矩阵及文档。确认改动后，用 `ASTER_ACME_UPDATE_ISSUANCE_TABLES=1` 重跑更新签发、挑战确认和发布表。`cargo test --locked -p aster_acme_cli_storage alpha4` 检查旧文件的状态、谓词对照与首次保存升级；`cargo test --locked -p aster_acme_cli certificate_reports_match_saved_bytes` 核对完整报告。

`cargo test --locked -p aster_acme_core -p aster_acme -p aster_acme_cli_storage -p aster_acme_cli account` 覆盖账户转换、身份比对、CLI 投影和本地文件。`every_state_event_pair_has_an_exact_result` 逐格比较状态、效果和具体拒绝，再核对[转换表](../crates/aster_acme_core/src/account/transitions.md)。修改规则时先更新独立预期，再用 `ASTER_ACME_UPDATE_ACCOUNT_TABLE=1 cargo test --locked -p aster_acme_core every_state_event_pair_has_an_exact_result` 重新生成并审查差异。`account/tests/alpha4` 中的七份字面量由更换宏之前的 v1 写入器生成；`alpha4_rows_are_read_only_until_save_then_round_trip_in_v2` 检查离线读取不回写、首次保存升级、精确 URL 和再次打开。`python3 scripts/test-account-terminal.py` 单独验证真实终端的同意流程。

## S1 部署与晋升回归

`cargo test --locked --lib -p aster_acme_core -p aster_acme -p aster_acme_cli_storage -- every_state_event_pair every_legal_row` 同时检查[吊销](../crates/aster_acme_core/src/revocation/transitions.md)、[部署](../crates/aster_acme/src/deployment/transitions.md)、[晋升](../crates/aster_acme_cli_storage/src/issuance/promotion/transitions.md)。确认独立预期后加 `ASTER_ACME_UPDATE_ISSUANCE_TABLES=1` 重跑，再去掉该变量核对。分别覆盖 40、465、28 个状态和事件组合；生成文档省略 `Unexpected`，部署表展示代表性载荷，重复入队、溢出及恢复前快照另有精确断言。

`cargo test -p aster_acme --locked deployment` 覆盖部署状态与事件矩阵；`cargo test -p aster_acme_cli_storage --locked promotion` 覆盖晋升表、W1–W6 崩溃窗口、copy 视图切换、取消后的租约和只读预览。`alpha4_promotions` 用真正的 alpha.4 存储序列化器输出验证 `cert.toml` 字节不变，以及 catalog 提交两侧的 Downloading journal 和 previous 副本恢复。这里只兼容 alpha.4，不对 alpha.2/alpha.3 放宽完整性验证。

`python3 scripts/generate-promotion-fixtures.py --target-dir <独立构建目录>` 在临时 git archive 中编译 alpha.4 的导出测试，重新生成这些夹具；不会修改发布 tag 或当前源码。夹具中的密钥都是本地测试临时生成的，未连接公网 CA。重新生成会改变随机密钥、时间戳与 loopback 端口，须审查对应差异。

## 证据记录

| 范围 | 记录 |
| --- | --- |
| 账户注册、换钥与远端交互 | [账户测试](account-testing.md) |
| 签发、文件恢复、续期、部署与平台差异 | [签发测试](issuance-testing.md) |
| 输出、panic和依赖feature | [CLI运行时测试](cli-runtime-testing.md) |

以上是带日期的验收记录，旧结果不证明当前checkout。新增测试结论注明revision/命令、平台、本地mock或外部系统边界；契约变化更新owner文档，不把每轮日志追加到架构。

预检feature矩阵独立按包构建，避免workspace feature合并隐藏缺失依赖：库默认关闭、仅runner、HTTP、DNS solver、CAA、TXT，以及CLI关闭预检均检查。脚本还独立运行 validation 各 feature 的库测试，并验证关闭预检的库生产依赖图不包含Hickory、空 validation 不包含 Tokio/tokio-util；CLI的external DNS发布仍通过独立resolver crate使用Hickory，不受建议性precheck开关影响；Linux专用CI执行该矩阵，其他平台仍运行默认完整产品测试。

Unix原生确认终端回归：`python3 scripts/test-confirmation-terminal.py` 在PTY中验证提示/输入同一行、可见答案、光标/删除/退格、大小写、非法输入与长度上限、默认否，以及不发送任何按键时的deadline/外部取消/shutdown和完整termios恢复。Linux/macOS CI执行；Windows保留原生编译和普通测试。

PKCS#12 原生终端回归：`python3 scripts/test-deployment-terminal.py` 验证隐藏密码与确认输入、取消零发布/零配置修改、JSON 不提示和 termios 恢复；Linux/macOS CI 执行。coverage 任务先运行普通测试保留 LLVM 数据，再通过 `cargo llvm-cov show-env --sh` 设置相同插桩环境，执行 PTY 驱动，最后导出合并报告，避免独立执行的终端测试遗漏于覆盖率。账户与部署驱动均可用 `--binary PATH` 复用已经插桩的测试程序；默认自行查找测试程序，子进程继承覆盖率环境。普通 Rust 测试不依赖 crate 归档之外的仓库脚本。密码来源、编码、解密、权限与自动部署的普通测试分别归 cli_storage 和 CLI deployment 模块。OpenSSL 互通使用手动验收，不引入自动测试依赖。

Provider 原生终端回归：`python3 scripts/test-provider-terminal.py` 在 PTY 中验证 add/show/cleanup/remove/update 和签发 Profile 选择、搜索、颜色与 NO_COLOR、默认否/取消、update 保存/丢弃草稿、子菜单返回并保留草稿及 termios 恢复，不执行真实 Provider 或访问 CA；Linux/macOS CI 同步执行。

账户条款原生终端回归：`python3 scripts/test-account-terminal.py` 使用 loopback CA、真实账户文件和 inquire 提示，覆盖 5 个注册与 19 个 update 场景。注册验证 `--yes --accept-terms` 不等待未来授权询问、显式同意、默认否、拒绝及取消；update 验证显式条款 flag 的人工确认与默认否、撤销确认同意/拒绝/取消时零 HTTP、菜单中的 `--yes` 不替代条款同意、三 scope 分别确认、拒绝/取消 profile 保留已提交联系人但不执行后续条款、profile 菜单只读取一次 directory、确认期间并发条款变更不覆盖、后续确认拒绝/取消时保留已提交 contacts/profile 的说明，以及 `crate::finish` 对拒绝或取消返回退出码 130（脚本运行 Rust 测试程序，测试子进程本身退出 0）。核对授权落盘、账户 POST 数量和 termios 恢复。Linux/macOS CI 同步执行，不访问公网 CA。

DNS 后端测试包括：registry 重复/未知 ID、编译 feature 集合、写请求前 checkpoint 确认、失败与部分结果、HTTP 精确字节/禁重试/禁重定向/收发上限/取消期限、Cloudflare 分页/同值所有权/错误脱敏/丢响应恢复/精确删除，以及华为云 RRset 结构化冲突后重读合并（单次调用最多四次写入）、description 保留和写入结果不确定时的所有权保留。CLI loopback 测试使用真实 Cloudflare 状态机、实际文件恢复存储和 ACME 服务；PTY 额外核对后端选择及敏感输入不回显。真实 DNS/CA 验收不由这些 mock 代替。

阿里云与 DNSPod 的 mock 测试验证签名字节、分页、所有权和清理边界。CLI 的 `signed_rpc` 测试把真实文件 checkpoint、跨进程租约、厂商 HTTP mock 和 ACME loopback 服务组合在同一签发流程中。覆盖已持久化 ID、创建响应丢失、恢复、TTL 回读和限频下限。独立 feature 矩阵验证未启用、单厂商启用和 registry 一致性。

华为云测试对照官方 HWS GET/POST 签名向量，验证 marker 分页、TXT 引号/转义、多 publication 同 owner、意图与 ID 恢复、描述保留、最后一个值删除、变更身份拒绝、有界冲突与 pending、限频脱敏。CLI `signed_rpc` 同时覆盖华为云文件恢复、跨进程争用、丢响应和取消后的 ACME loopback 签发/清理。它证明本地契约，不证明云端 CAS 或真实厂商/公网 CA 验收。

证书链交互复用统一颜色、Esc/上下键和取消语义的 `inquire` 控件；跟随默认策略与具体默认链的独立映射、单链/多链的默认否及保存偏好、选链/确认两步的空闲期限与取消，以及终端恢复由 CLI 单测与 `scripts/test-chain-terminal.py` 覆盖；inquire 子进程退出或被终止后先回收再恢复父进程保存的终端模式。macOS 比较只忽略内核恢复 canonical 模式时产生的瞬时 PENDIN，其余 termios 项逐项校验。
