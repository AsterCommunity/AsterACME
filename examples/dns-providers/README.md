# Cloudflare 外部 DNS Provider 示例

`cloudflare_adpp.py` 是一个实现 [ADPP v1](../../developer-docs/rfc/dns-provider-protocol/0001-asteracme-dns-provider-protocol.md) 的外部 DNS provider executable，通过 Cloudflare API v4 完成 DNS-01 的 `present` 与 `cleanup`。仅依赖 Python 3.9+ 标准库，无第三方包。Provider 配置、凭据边界和恢复语义见 [Provider 操作文档](../../developer-docs/dns-providers.md)。

## 安装与配置

脚本需要绝对路径解释器（AsterACME 启动 provider 时不继承 ENV，`/usr/bin/env` shebang 不可依赖）。两种配置方式任选其一：

```sh
# 方式一：直接执行脚本（依赖 /usr/bin/python3 存在且脚本有可执行位）
aster-acme provider add cf-prod \
  --exec /absolute/path/examples/dns-providers/cloudflare_adpp.py \
  --allow-zone example.com

# 方式二：显式解释器 + 脚本参数（Windows 或无 /usr/bin/python3 的平台）
aster-acme provider add cf-prod \
  --exec /absolute/path/python3 \
  --arg=/absolute/path/examples/dns-providers/cloudflare_adpp.py
```

凭据写入 Profile 的 `provider_custom`（文件为 owner-only 权限）：

```toml
[provider_custom]
# 两种凭据来源二选一：
api_token = "cloudflare-api-token"        # 直接保存 token（会存入 Profile 文件）
# token_file = "/absolute/path/token"     # 或让脚本从自有文件读取

# 可选项：
# zone_id = "0123456789abcdef0123456789abcdef"  # 固定 zone，跳过自动发现
# api_base = "https://api.cloudflare.com/client/v4"  # 仅本地 mock 测试覆盖
```

Cloudflare token 需要 `Zone → DNS → Edit` 权限并授权到目标 zone。子进程不继承 ENV，`CLOUDFLARE_API_TOKEN` 之类环境变量不会生效。

## 行为要点

- **Zone 发现**：从发布名逐级上溯查询 `GET /zones?name=`，最长后缀匹配；多账号 token 看到同名 zone 时报 `zone_ambiguous`。
- **发布身份**：0.2.0 在 Cloudflare comment 保存 `asteracme-` 前缀、完整发布 ID 的摘要和记录元组（zone、名称、值、请求 TTL）的摘要。标记长度 97 个字符，不截断长 ID。查询同一 zone 下已有发布标记，并按 owner 复核；同一记录重试返回相同回执，相同 ID 不能指向另一份已观察到的记录。
- **用户记录保护**：不含托管标记的同值记录标为 `preexisting`，清理保留。其他发布已占用同一值、多个同值记录、旧版 43 字符标记或两次查询结果冲突时返回 `record_conflict`。不同 TXT 值可共用同一名称。重复创建的 API 拒绝也走相同对账。
- **精确清理**：回执的 `record_id` 是不透明的 `cf1:` 标识，绑定 zone、记录 ID 和发布标记。删除前重新读取并核对记录 ID、类型、名称、内容和标记，证据不符时返回 `record_not_owned`。只有明确的记录不存在（HTTP 404 且 Cloudflare 81044）视为已清理。读取和删除是两个 API 调用，不能与外部写入者原子隔离。
- **错误映射**：401/403/429/5xx 分别映射为 `authentication_failed`/`authorization_denied`/`rate_limited`/`provider_unavailable`。写操作后的 408、5xx、传输失败及未确认的创建结果保留 `unknown`。不通过服务端错误文本判定重复创建。
- **TTL**：按请求值写入，收敛到 Cloudflare 允许的 60–86400 秒；请求省略 `ttl_seconds` 时创建请求不带 `ttl`，由 Cloudflare 使用自动 TTL。
- stderr 输出人类可读诊断；stdout 只承载协议响应。脚本自身不打印 token。

## 从 0.1.0 升级

先用原版本核对并完成待清理的发布，再替换脚本。旧版裸记录 ID 没有 zone 与发布绑定，0.2.0 不会据此删除记录；未确认的旧发布须人工核对，不能靠手改回执继续。ADPP v1 字段和内置 Cloudflare 后端不变。宿主须保持目标及 zone 绑定稳定，示例没有跨 zone 的全局发布登记表。

## 本地测试

```sh
python3 -m unittest discover -s examples/dns-providers/tests
```

测试内置一个 Cloudflare API mock（本地回环 HTTP server），覆盖创建、幂等重试、preexisting 保留、部分失败、清理 fail closed、请求级错误、限流与凭据缺失路径，不联网、不使用真实凭据。

[历史 staging 记录](../../developer-docs/issuance-testing.md)不能证明 0.2.0 的真实互操作；接入真实 zone 前先按 [dns-providers.md](../../developer-docs/dns-providers.md) 的建议在受控 zone 与 staging CA 验证完整链路。
