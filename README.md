# Cocklite

Windows 端从离线的 Cockpit Tools 数据目录只读生成签名密封包。Ubuntu 端用一个 Rust CLI 管理 SQLite、独立的 Mihomo 子进程和 Codex API。服务只监听 `127.0.0.1:18291`；正式入口是 HTTPS，临时联调可使用 SSH 转发。无需桌面环境。

## 先演练

以下命令只使用自动生成的账号、回环端口和临时目录。需要稳定版 Rust（建议 1.90+，Windows 需 MSVC）。依赖下载与构建可联网；测试不依赖真实订阅或 Codex 凭据。仓库已包含固定上游提交的必要无头实现切片，fresh clone 不需要 `E:\cockpit`、`COCKPIT_SOURCE` 或其他兄弟目录。

```powershell
$work = 'E:\Cocklite-build'
$env:TEMP = $env:TMP = "$work\tmp"
$env:CARGO_HOME = "$work\cargo"
$env:CARGO_TARGET_DIR = "$work\target"
$env:CARGO_BUILD_JOBS = '3'
New-Item -ItemType Directory -Force $env:TEMP,$env:CARGO_HOME,$env:CARGO_TARGET_DIR | Out-Null
cargo build --workspace --locked
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

外部程序测试：把 `MIHOMO`、`CADDY_BIN`、`OPENCODE_BIN` 设成经过校验的 Mihomo 1.19.35、Caddy 2.11.9 和 OpenCode V2 CLI 的**绝对路径**，再执行 `cargo test --locked -- --include-ignored --skip preview_gateway`。独立 CLI 只读临时 `sample.txt`，禁用共享服务并隔离配置、缓存、环境及用户目录；Caddy 使用临时 CA，不安装系统信任。测试真实代理时每个 CONNECT 出口只能连回自己的本地模拟上游。Ubuntu CI 还在一次性 runner 上通过 SSH 安装测试服务并检查重启。`tests/ubuntu.sh` 只适用于一次性 GitHub 托管 VM。

手动预览：选空闲测试端口，在一个终端执行 `$env:PREVIEW_PORT='39871'`、`cargo test --locked preview_gateway -- --ignored --nocapture`，另一个终端执行：

```powershell
$base='http://127.0.0.1:39871/v1'
$headers=@{Authorization='Bearer only-for-isolated-tests-local-api'}
Invoke-RestMethod "$base/models" -Headers $headers
Invoke-RestMethod "$base/responses" -Method Post -Headers $headers -ContentType application/json -Body '{"model":"gpt-5.4","input":"ping"}'
Invoke-RestMethod "$base/chat/completions" -Method Post -Headers $headers -ContentType application/json -Body '{"model":"gpt-5.4","messages":[{"role":"user","content":"ping"}]}'
```

预期两种接口均返回 `pong`；加 `"stream":true` 查看 SSE。Ctrl-C 退出，删除临时数据。模拟上游和预览密钥只编译进测试程序。

## 建立信任（只需一次）

1. 目标为 Ubuntu 24.04 x86_64，需 systemd、Python 3、OpenSSH、tar、校验过的 `/usr/local/bin/mihomo`；使用已有的专用 SSH 管理别名和已核验的 known_hosts，脚本要求非交互式 `sudo -n`。只对受信任的独立机器和构建产物执行。Mihomo 独立安装，遵循其发行许可；Linux 版本和 SHA-256 见 `.github/workflows/check.yml`。程序按账号分进程，更新期新旧引擎可共存，先测量目标机器的内存余量，分批扩容。不要覆盖现有代理或站点。
2. Linux 上 `cargo build --release --locked -j 3`，将 `target/release/cocklite` 放在 Windows 的私有工作目录（也可以下载 Ubuntu CI 的 `cocklite-ubuntu-x86_64` 产物）。Windows `cargo build --release --locked`。密钥目录放在仓库外，NTFS 权限仅限操作者。示例：

```powershell
$cli = "$env:CARGO_TARGET_DIR\release\cocklite.exe"
$keys = "$work\private\signing"
$remote = 'gateway-test' # 已核验的 SSH 别名
$opts = @{Remote=$remote; Keys=$keys; LinuxBinary="$work\private\linux\cocklite"}
& $cli --root $keys init-signer
.\deploy\deploy.ps1 @opts -Bootstrap
```

3. 初始化只上传 `signer.pub` 和程序等公开文件。主机创建低权限用户和 `0700` 的 `/var/lib/cocklite`，生成 `recipient.key`、`recipient.pub`、`api.key`、`admin.key`。用可信通道核对输出的收件公钥后，保存单行 ASCII Base64 为 `$keys\recipient.pub`。仅 `api.key` 通过安全渠道交给客户端；管理密钥、收件私钥和数据库留在主机，签名私钥留在 Windows。不要粘贴到命令行、日志或配置仓库。包使用 X25519 sealed box、Ed25519 签名；服务端先验签再解密。SQLite 和运行时引擎配置含明文敏感信息，应限制本地访问并使用加密磁盘和备份。

## 独占交接与导出

真实交接另行授权。先用合成资料完成上述演练。正式切换前先把本机依赖原网关的客户端迁出或暂停，停止本机 API、自动刷新、额度检测、唤醒、账号同步和所有使用同份 OAuth 凭据的 Codex 进程，关闭自启动和托盘进程，确认没有相关监听和外连。不能确认时不要启用服务器。

后续在**禁用网络适配器的 Windows VM** 中用完整版管理离线副本；先断网再导入，避免后台刷新或经宿主代理外连。新账号需要在线登录时用不含已交接账号的独立环境，完成后关闭运行者，再离线导入管理副本。服务器持有最新刷新令牌，禁止把旧副本重新联网。导出器不能停止独立的桌面进程，服务锁只保护同一服务目录。交接演练要核对离线 VM 无网络，重复导出后服务器 `status` 的 `generation` 只在服务器刷新时增加；回迁前停止服务器并通过官方登录重新授权，勿恢复旧令牌。

```powershell
$snapshot = "$work\private\offline-copy"
$pack = "$work\private\members-01.pack"
& $cli --root $keys export $snapshot $pack
```

输入：v1.6.2 `codex_local_access.json` 的 `accountIds`、`codex_accounts/<id>.json`、`secure-account-storage.key` 及按哈希引用的 `codex-proxy-assets/*.json`。仅支持带 `account_id`、access/refresh token、明确 `cockpit-proxy://` 绑定的 Codex OAuth 成员。仅复制所选节点、嵌套组和拨号链；选择器保留选择，支持静态 select、fallback、url-test、load-balance、原生节点和离线 YAML provider 快照。全局规则、动态筛选/覆盖、未支持的旧协议、重名歧义、缺失依赖、循环、DIRECT 或 PASS 将拒绝导出；此时在本地改绑明确的静态节点或组。无需把订阅地址交给服务器。

## 一次 SSH 部署与更新

```powershell
# 临时联调：只公开无凭据 GET /healthz。指定已预留、受防火墙限制的独立端口。
.\deploy\deploy.ps1 @opts -Package $pack -HealthPort 18081
ssh -N -L 127.0.0.1:39872:127.0.0.1:18291 $remote
# 临时客户端使用 http://127.0.0.1:39872/v1；不要给公网 HTTP 发送密钥。
```

正式域名：先配 DNS、开放 HTTPS 和 ACME 需要的端口，由 Caddy 管理证书。在已运行的 Caddy 的 `/etc/caddy/Caddyfile` 中单独添加 `import /etc/caddy/cocklite.caddy`，预建空的导入文件；已有其他反代占用端口时先协调站点，不能并行抢占。然后：

```powershell
.\deploy\deploy.ps1 @opts -Package $pack -Domain api.example.org
```

正式模式关闭临时健康端口。Caddy 只转发三条 API 路径，SSE 立即刷新；不要转发 `/control`。SSH 无需常驻。切回临时模式前需自行撤下原 HTTPS 站点。每次部署校验包及公钥，更新相同二进制和单元时无需重启；二进制或单元变化会重启，应安排维护窗口。完整名单为默认模式，预览有移除时会停止，确认同一份包后用相同命令附加 `-ConfirmRevision <预览版本>`。若仅向现有名单添加或修改列出的成员，导出时增加 `--incremental`。不要复用旧包作回滚，旧包可改变配置。更新不会覆盖既有 OAuth 凭据，已移除身份的凭据也会保留以供回滚。需重新登录的身份须另行安排维护，普通导入不能重置服务器令牌。

```bash
sudo systemctl status cocklite
sudo journalctl -u cocklite -n 30
ctl() { sudo -u cocklite /usr/local/bin/cocklite --root /var/lib/cocklite "$@"; }
ctl status                    # revision、成员、可用性、刷新代数、额度检查和冷却时间
ctl preview /var/lib/cocklite/new.pack
ctl apply /var/lib/cocklite/new.pack 1  # 使用刚预览的 revision；文件须仅服务用户可读
ctl rollback 2                # 使用当前 revision，切回上一个名单和路由
```

只有所有候选引擎启动成功且数据库提交后才切换，旧请求持有自己的引擎直到流结束。额度每五分钟检查一次，推理前检查过期；账号冷却或连接建立失败时尝试另一个账号的独立出口，状态不明或已输出时不重放。子进程死亡后该出口不可用，可重新应用配置或重启服务恢复。`status` 的 available 表示本地引擎可调度，不代表上游实时可达。

## OpenCode V2

将下列片段合并到独立客户端 `opencode.json`，用受保护的环境变量 `COCKLITE_KEY` 提供服务 `api.key`。首次用测试目录、隔离 HOME/XDG 和 `opencode run --standalone --model cocklite/gpt-5.4 "ping"` 验证，再切换日常客户端。

```json
{
  "providers": {
    "cocklite": {
      "name": "Cocklite",
      "env": ["COCKLITE_KEY"],
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {"baseURL": "https://api.example.org/v1"},
      "discovery": {"format": "openai"},
      "models": {"gpt-5.4": {"name": "GPT-5.4"}}
    }
  },
  "model": "cocklite/gpt-5.4"
}
```

`GET /v1/models` 是静态兼容列表，实际权限由上游决定。`POST /v1/chat/completions` 和 `/v1/responses` 均支持 JSON、SSE、函数调用和结果。上游始终用 Codex Responses 的 `stream:true, store:false`。每轮携带完整对话和工具调用历史；不支持 `previous_response_id`、持久会话或任意自定义上游地址。客户端不可指定代理、身份头或刷新端点。
