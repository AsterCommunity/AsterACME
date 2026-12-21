# 文档索引

## 从哪里开始

- DNS自动发布：[Provider配置与清理](dns-providers.md)。
- 使用CLI：[中文README](../README.zh.md)、[CLI契约](cli-contract.md)。
- 容器运行与compose：[容器镜像](docker.md)。
- 修改代码：[项目契约](project-contract.md) → [任务路由](task-routing.md) → 对应owner文档及crate README。
- 理解结构：[架构概览](architecture.md)、[Rust与依赖约定](rust-guidelines.md)。
- 查互联网协议：[IETF 规范与接入边界](rfc-reference.md)。
- 查项目决策：[AsterACME RFC 目录与流程](../docs/src/content/docs/rfcs/index.md)、[编写模板与变更路由](rfc/README.md)。
- 查验证：[测试入口](testing.md)。

## 文档职责

| 文档 | 唯一负责内容 |
| --- | --- |
| 根AGENTS.md | 加载顺序、任务入口及少量硬约束 |
| ../docs/ | 使用与运维指南、AsterACME RFC 目录和双语设计正文（Astro Starlight）；构建与侧边栏见其 astro.config.mts |
| project-contract.md | 长期产品/可靠性不变量 |
| architecture.md | crate归属、依赖方向及当前调用链 |
| task-routing.md | 按任务定位文档、代码、验证范围 |
| rust-guidelines.md | Rust组织、依赖及本仓库约束 |
| dns-providers.md | DNS Provider Profile、凭据、CNAME、传播与清理操作 |
| docker.md | 容器镜像标签与验签、数据目录、exec子命令shim、compose及reload边界 |
| cli-contract.md | 参数、配置、交互、输出和退出码 |
| certificate-lifecycle.md | 托管身份、续期、ARI、吊销与删除语义 |
| design/account.md | 账户协议、确认及换钥恢复 |
| design/dns-backends.md | DNS后端注册、厂商状态机、宿主effects和RRset并发契约 |
| design/issuance.md | 签发、验证材料及solver生命周期 |
| design/storage.md | 文件、查询、平台发布与恢复 |
| design/runtime.md | 输出会话、HTTP池及panic |
| rfc/README.md | 贡献者 RFC 变更路由、模板和校验入口 |
| rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md | 已接受的 AsterACME DNS Provider Protocol（ADPP）规范原文 |
| rfc-reference.md | 权威来源、扩展实现与缺口 |
| testing.md | 按风险选择检查和执行命令 |
| github-automation.md | GitHub 标签体系、自动化 workflow 入口及权限边界 |
| *-testing.md | 有日期及平台范围的测试证据 |

## 维护规则

每页围绕一个读者任务，细节放回所有者，通过链接发现，避免复制契约。已有owner页面能容纳时不新增平行说明；根AGENTS不追加实现日记或验证命令清单。

当前契约、未来设计和历史记录要明确区分。代码示例应对应当前API；无法执行的设想标为设计草案，不冒充现有用法。旧验收不能证明当前checkout，规范性结论链接RFC/供应商原文。

README.md/README.zh.md与CHANGELOG.md/CHANGELOG.zh.md配对；开发者文档目前使用中文，不为文件数对称制造英文空页。对外文档站（docs/）承担用户/运维指南和双语架构 RFC，本目录不复制其正文。新增/移动文档同时更新索引、任务路由和引用。链接校验：`python3 scripts/check-doc-links.py`（只检查本地路径，不联网）。

更新日志沿用 [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) 和 [SemVer](https://semver.org/spec/v2.0.0.html)。两种语言使用同一组英文分类 `Added`、`Changed`、`Deprecated`、`Removed`、`Fixed`、`Security`，只列非空分类。破坏性变更在对应条目中标明。`[Unreleased]` 对比最近发布标签与 `HEAD`；发布章节用 `## [X.Y.Z] - YYYY-MM-DD`（可带预发布后缀），标题不带 Git 标签的 `v`，与[发版摘要提取](../.github/workflows/release.yml)一致。
