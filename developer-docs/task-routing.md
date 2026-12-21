# 开发任务路由

先读[项目契约](project-contract.md)。本表给出最小上下文和代码起点，后续沿实际调用链阅读相邻实现与测试。

| 任务 | 先读 | 代码入口 | 验证重点 |
| --- | --- | --- | --- |
| 账户注册/找回/联系人/停用/换钥 | [账户设计](design/account.md)、[RFC](rfc-reference.md) | aster_acme/account、core/account、cli_storage/account、CLI commands/account | 意图先保存、确认身份、租约、双钥、取消与重启恢复 |
| ACME wire/JWS/transport/Problem | [RFC](rfc-reference.md)、[运行时设计](design/runtime.md) | protocol、aster_acme/transport、crypto | 精确URL/签名、nonce、明确未发送与结果未知、未知扩展 |
| 签发/恢复/验证材料 | [签发设计](design/issuance.md) | aster_acme/issuance、core/machine、CLI cert/validation | 固定key/CSR、终态problem、ack/finalize重放边界 |
| DNS Persist草案/持久TXT | [签发设计](design/issuance.md)、[RFC草案版本](rfc-reference.md#dns-persist-草案实现2026-11-14) | protocol/{directory,order}、aster_acme/challenge/dns_persist、issuance/{authorization,service}、cli_storage/issuance/generation、CLI cert/validation | 无token、账户控制权证明、长期保留、换钥/续期复用、旧草案拒绝 |
| DNS provider / ADPP | [Provider操作](dns-providers.md)、[后端状态机](design/dns-backends.md)、[AsterACME RFC 0001](rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md)、[签发设计](design/issuance.md)、[RFC参考](rfc-reference.md#dns-01-自动化) | aster_acme_dns、dns_builtin、dns_http、dns_adpp、dns_resolver、provider_publication、issuance/publication、cli_storage/provider、CLI provider/validation | 幂等publication ID、逐记录回执落盘、DNS TXT所有权清理、CNAME允许策略、子进程取消/期限 |
| CAA/TXT/HTTP建议性预检 | [签发设计](design/issuance.md)、[RFC](rfc-reference.md) | core/caa、aster_acme/precheck、validation/{caa,txt}、CLI cert/precheck | CA身份任选、父域/别名、通配符、DNS失败与空集、建议性预算/取消 |
| HTTP/webroot/standalone/TLS-ALPN | [签发设计](design/issuance.md)、[CLI](cli-contract.md) | CLI cert/validation/{webroot,listener,standalone,tls_alpn,manual} | 所有权、取消/期限、线程/终端恢复、清理用户替换文件 |
| 续期/ARI/吊销/删除 | [生命周期](certificate-lifecycle.md) | aster_acme/{renewal,renewal_calculation,revocation}、cli_storage/issuance、CLI cert | 过期边界、时间窗口、旧in_use保留、批量已提交结果 |
| 账户/证书密钥吊销 | [生命周期](certificate-lifecycle.md#吊销)、[RFC原文核对](rfc-reference.md#9-证书私钥吊销原文核对2026-11-14) | revocation/{authority,tests}、storage/revocation、crypto/{key,jwk}、cli_storage/issuance/revocation、CLI cert/revocation | kid/jwk互斥、SPKI匹配、无账户/CSR、固定DER/原因、未发送/未知结果、租约与取消 |
| daemon/周期证书维护 | [生命周期](certificate-lifecycle.md) | aster_acme/maintenance、renewal/refresh、storage/query、cli_storage/issuance、CLI cert/renewal+deployment、commands/daemon | ARI和续期分别筛选、准入白名单、真实跨进程争用、固定材料复用、in_use保护、自动部署/报告 |
| 存储查询/文件/恢复/部署发布 | [存储设计](design/storage.md) | storage/query、cli_storage/{inventory,issuance,account,state_file,toml_file} | 路径裁剪、持锁重验、故障恢复、平台差异 |
| Crate 所有权边界 / Issue #6 | [架构概览](architecture.md)、[项目契约](project-contract.md) | 所有 crate 的业务策略、adapter 与 workspace 依赖方向 | 策略只有一个 owner，storage 仅在锁内重验持久化快照，跨 crate 规则有契约测试 |
| deploy/reload | [CLI部署契约](cli-contract.md#证书部署)、[存储设计](design/storage.md) | CLI cert/deployment、cli_storage/issuance/deployment | 完整准备、逐文件替换、进程输出/取消、部分失败 |
| 参数/交互/配置/输出 | [CLI契约](cli-contract.md)、[运行时](design/runtime.md) | CLI common、commands、config | 非TTY/JSON、缺省值、转义、最终报告与退出码 |
| 构建/CI/依赖策略 | [Rust约定](rust-guidelines.md)、[测试](testing.md) | Cargo.toml、CLI build.rs、scripts、.github/workflows | 原生平台、编码、可复现构建、feature漂移 |
| 容器镜像/compose/exec shim | [容器运行](docker.md)、[测试](testing.md) | docker/{Dockerfile,entrypoint.sh,docker-compose.yml}、.github/workflows/docker-image.yml | 本地构建版本戳、exec子命令、compose schema、shim与CLI顶层命令同步 |
| 标签/仓库自动化/workflow 变更 | [GitHub 自动化](github-automation.md) | .github/aster-automation.json、.github/workflows、.github/ISSUE_TEMPLATE | workflow 名称与订阅契约、Action pin 一致、actionlint |
| 跨 crate 架构、协议、持久化或恢复决策 | [RFC 路由与模板](rfc/README.md)、[流程与目录](../docs/src/content/docs/rfcs/index.md) | `docs/src/content/docs/{,en/}rfcs/`、`.github/ISSUE_TEMPLATE/rfc.yml` | 核实本仓库跟踪单和批准状态、双语登记、兼容性及验收；与 IETF 标准区分 |
| 文档 | [文档索引与规则](README.md) | docs及对应crate README | owner唯一、链接、双语和当前事实 |
| 对外文档站内容 | [文档站](../docs/)、[文档索引与规则](README.md) | docs/src/content/docs/{,en/}、astro.config.mts侧边栏 | 中英页面对等、站内链接由starlight-links-validator校验、内容对应当前CLI行为 |

验证命令集中在[测试指南](testing.md)。Review先绑定被审查revision，对照当前代码验证；同类问题从共享所有权入口修复，不按评论数量创建重复分支。
