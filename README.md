# 纸间 Inkstone / 织星 Starmix 共用云服务端

第一版可运行骨架：一台机器、一个 Node 进程、一个 SQLite 文件、一个安装包目录。
**零 npm 依赖**，只用 Node 24 内置模块（node:http / node:sqlite / node:crypto）。

## 本机三条命令

```powershell
node server.js init                      # 建库（可重复跑；也会在启动时自动建）
node server.js keygen                    # 生成 data/master.key（主密钥，别提交）
node server.js                           # 起服务：http://127.0.0.1:8080
```

厂商 key 入库（从 stdin 读，别放进命令行历史）：

```powershell
Get-Content .\key.txt | node server.js vendor-key set --app inkstone --vendor cfgateway
node server.js vendor-key list --app inkstone
```

账号（作者手动建 / 重置，不做自助找回）：

```powershell
'至少十个字符的密码' | node server.js account add --app inkstone --username holly
'新密码至少十个字符' | node server.js account reset-password --app inkstone --username holly
node server.js account disable --app inkstone --username holly   # 停用：不再签发、已有登录令牌立刻被拒
node server.js account enable --app inkstone --username holly    # 启用：恢复
```

停用只改 `accounts.status`，**不撤销已发出的模型密钥**：它们按 `credentialTtlSec`（默认 30 天）自然到期，
期间停用账号既不能换新密钥、也不能用令牌访问账号接口。要立刻收回就换厂商 key（`vendor-key set`，旧 key 进 30 天退役期）。

自检：

```powershell
node --test
```

手工看两眼：

```powershell
curl.exe -s http://127.0.0.1:8080/healthz
curl.exe -s 'http://127.0.0.1:8080/v1/releases/stable/latest?app=inkstone'
node server.js prune --days 30           # 30 天清理，独立可跑
```

## 三个根

| 根 | 默认 | 环境变量 |
|---|---|---|
| 代码 | 本目录 | — |
| 数据 | `./data`（app.db / master.key / 备份） | `DATA_DIR`、`DB_PATH` |
| 配置 | `./config.json`（跟代码走，只放非机密项） | `CONFIG_FILE` |
| 安装包 | `./releases` | `PACKAGES_ROOT` |
| 主密钥 | `./data/master.key` | `MASTER_KEY_FILE`、`MASTER_KEY`（base64 32 字节） |

线上布局见 `deploy/api.env.example`（`/srv/inkstone`、`/etc/inkstone`）。
`config.json` 进仓库：模型清单、服务白名单、限流与时长这类结构化内容跟着版本走（改它就该发一次版）。
厂商 key、主密钥、管理员 token 摘要走环境变量或数据库，**不进 config.json**。

## 接口（附录 B）

| 方法 | 路径 | 鉴权 |
|---|---|---|
| GET | /healthz | 无 |
| GET | /v1/releases/{channel}/latest?app= | 无（也认 `X-App`） |
| GET | /v1/models | 无 |
| POST | /v1/devices/register | 无（严格限流） |
| POST | /v1/auth/register · login · refresh · logout | 见文件 |
| GET/DELETE | /v1/accounts/me | Bearer（账号） |
| POST | /v1/credentials/issue | Bearer（账号或设备） |
| POST/GET | /v1/generations | Bearer（账号或设备） |
| GET | /dl/{app}/{channel}/{file} | 线上由 nginx 直发，本机 Node 兜底（支持 Range） |
| GET | /v1/admin/stats · /v1/admin/generations | `X-Admin-Token`，`ADMIN_TOKEN_SHA256` 为空则 404 |

错误体固定 `{error:{code,message,field,requestId}}`；日志只打元数据，**永不打印请求体**。
停用账号的接口一律 403 `account_inactive`（登录、签发、令牌校验三处同一套）。

`/v1/models` 返回 `config.json` 的 `models`：gpt-6.2-sol / gemini-4-neon / deepseek-flash，三条都走 `cfgateway` 网关，
与客户端线路表（`src/model-access/routes.js`）一一对应；换模型只改 `config.json`，客户端不用动。

## 部署（照抄 deploy/）

```
deploy/inkstone-api.service   → /etc/systemd/system/
deploy/nginx-inkstone.conf    → /etc/nginx/sites-available/inkstone.conf
deploy/api.env.example        → /etc/inkstone/api.env
deploy/backup.sh, prune.sh    → /srv/inkstone/scripts/
deploy/inkstone.cron          → /etc/cron.d/inkstone
```

域名、证书、备案不在这一版里。
