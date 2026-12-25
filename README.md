# MySSH Sync Server（社区开源自建版）

**MySSH Sync Server** 是 [MySSH](https://myssh.dev) 桌面客户端的官方开源同步服务端（社区版）。使用纯 Go + SQLite 构建，单容器即可在你的个人 VPS、家庭 NAS 或企业内网中 30 秒搭建完全自主可控的多账号端到端加密同步中心。

- **当前版本**：`v1.2.16`（唯一版本源：`VERSION`）
- **Docker Hub 镜像**：`zhoujie218/myssh-sync:latest`（推荐） / `zhoujie218/myssh-sync:1.2.16`
- **桌面客户端官网与下载**：[https://myssh.dev](https://myssh.dev)
- **开源协议**：[Apache-2.0](LICENSE)

---

## 核心特性

- **本地加密 · 服务端零明文**：桌面端用主密码本地派生 `AuthKey`（登录）与 `SyncKey`（加解密），`SyncKey` 永不离开用户电脑，服务端仅盲存高压缩 AES-256-GCM 密文。
- **多账号完全隔离**：可给自己、家人或小团队成员开通独立账号，所有主机、私钥、设备会话与 WebSocket 推送房间严格按 `user_id` 隔离。
- **实时无感同步 & 冲突防覆盖**：基于 30 秒一次性票据的 WebSocket 实时推送 + `base_version` 乐观锁合并，多台电脑毫秒级同步不覆盖。
- **零限制自建体验**：无设备数限制、无主机数限制，支持云端历史版本一键回滚。
- **零外链现代化 Web 管理台**：内嵌纯静态管理后台，支持明暗主题、宿主机硬件实时监控、账号与设备管理、注册策略（开放 / 邀请码 / 关闭）、TOTP 两步验证（2FA）与安全审计日志。
- **可视化自动定时备份与一键还原**：默认每日 `03:30` 自动创建 `.tar.gz` 压缩归档快照（保留 10 天），支持后台下载、上传本地备份还原、SHA-256 与 SQLite 完整性校验，还原前自动留存保护快照、失败自动回滚。
- **极低资源占用**：零 CGO 单二进制 + Alpine 精简镜像，空闲内存仅约 **15–25 MB**。

---

## 快速部署

### 方式一：Docker Compose（推荐）

```bash
mkdir -p /www/wwwroot/myssh-sync/data && cd /www/wwwroot/myssh-sync
```

创建 `docker-compose.yml`：

```yaml
services:
  myssh-sync:
    image: zhoujie218/myssh-sync:latest
    container_name: myssh-sync
    restart: unless-stopped
    ports:
      - "127.0.0.1:8822:8822"
    volumes:
      - ./data:/data
    environment:
      PORT: "8822"
      DATA_DIR: "/data"
      INIT_ADMIN_USER: "admin"
      # 首次启动请设置强密码；留空时系统会自动生成随机强密码并输出到容器日志
      INIT_ADMIN_PASS: "ChangeMe_StrongPass_2026!"
      DEFAULT_QUOTA_MB: "100"
      MAX_REVISIONS_PER_USER: "5"
      MAX_BACKUPS: "20"
      TRUST_PROXY: "true"
      TZ: "Asia/Shanghai"
```

启动服务并查看日志：

```bash
docker compose up -d
docker logs -f myssh-sync
```

### 方式二：单条 `docker run` 命令

```bash
docker run -d \
  --name myssh-sync \
  --restart unless-stopped \
  -p 127.0.0.1:8822:8822 \
  -v /www/wwwroot/myssh-sync/data:/data \
  -e INIT_ADMIN_USER=admin \
  -e INIT_ADMIN_PASS="ChangeMe_StrongPass_2026!" \
  -e TRUST_PROXY=true \
  -e TZ=Asia/Shanghai \
  zhoujie218/myssh-sync:latest
```

> 如为局域网内网直接 IP 访问测试，可将 `-p 127.0.0.1:8822:8822` 改为 `-p 8822:8822`；**公网部署强烈建议仅绑定 `127.0.0.1:8822` 并前置 Nginx / Caddy / 宝塔 HTTPS 反向代理**。

---

## HTTPS 反向代理配置（含 WebSocket 转发）

在 Nginx 或宝塔站点配置中添加如下代理规则（必须转发 WebSocket 的 `Upgrade` / `Connection` 头，实时同步才能生效）：

```nginx
location / {
    proxy_pass http://127.0.0.1:8822;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;
    client_max_body_size 50m;
}
```

配置完成后访问 `https://你的域名/health`，返回如下 JSON 即表示运行正常：

```json
{"app_name":"MySSH Sync","auth_mode":"account-e2ee","edition":"community","service":"myssh-sync-server","status":"ok","version":"1.2.16"}
```

---

## 在 MySSH 客户端中连接自建服务器

1. 下载并安装 [MySSH 桌面客户端](https://myssh.dev/download)（v1.3.1 及以上）；
2. 在首次引导页或 **设置 → 云同步** 中，将顶部同步模式切换为 **「自建服务器」**；
3. 填入你的自建同步地址（例如 `https://sync.example.com` 或内网 `http://192.168.1.10:8822`）；
4. 使用你的账号与主密码登录，即可享受无设备数、无主机数限制的实时端到端加密云同步。

---

## 环境变量说明

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PORT` | `8822` | 服务监听端口 |
| `DATA_DIR` | `./data` | 持久化数据目录（包含 SQLite 数据库、签名密钥 `.server_secret`、备份与轮转日志） |
| `INIT_ADMIN_USER` | `admin` | 首次启动创建的管理员用户名（仅空库时生效） |
| `INIT_ADMIN_PASS` | 自动生成 | 首次启动创建的管理员密码，留空则生成强随机密码打印到日志 |
| `DEFAULT_QUOTA_MB` | `100` | 单账号默认密文存储配额（MB） |
| `MAX_REVISIONS_PER_USER` | `5` | 单账号默认保留历史密文版本数 |
| `MAX_BACKUPS` | `20` | 备份快照最大保留上限 |
| `TRUST_PROXY` | `true` | 是否信任反代 `X-Forwarded-For` / `X-Forwarded-Proto` 头 |
| `CORS_ALLOWED_ORIGINS` | 空 | 额外允许跨域的来源白名单（逗号分隔；同源与桌面原生客户端默认放行） |

---

## 升级、备份与回滚

1. **升级前备份**：登录 Web 管理台 → **备份与还原** → 点击 **「+ 立即创建备份」** 并可下载到本地留存；
2. **拉取新版镜像并重启**：
   ```bash
   docker compose pull && docker compose up -d
   ```
3. **验证**：检查 `curl -fsS http://127.0.0.1:8822/health` 返回预期版本号；
4. **回滚**：如遇异常，改回 `docker-compose.yml` 中的上一精确镜像版本执行 `docker compose up -d`，必要时在管理台一键还原升级前快照即可。

---

## 从源码构建

需要 Go 1.24+：

```bash
go vet ./...
go test -v -race ./...
docker build --build-arg APP_VERSION=1.2.16 -t myssh-sync:1.2.16 .
```

---

## 社区致谢与友情链接

- 本开源项目认可并支持 **[LINUX DO](https://linux.do/)** 社区的开源分享与技术交流精神，欢迎各位佬友使用、审阅代码并提出建议。
- 配套免费桌面客户端官网与文档：[MySSH (`myssh.dev`)](https://myssh.dev)
