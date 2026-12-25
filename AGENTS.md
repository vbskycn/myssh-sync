# AGENTS.md

面向 AI 协作开发 **MySSH Sync Server（社区开源版，`vbskycn/myssh-sync`）** 的仓库级约束。

- **定位边界**：本仓库为 MySSH 的纯净开源自建同步服务端（社区版，Apache-2.0），专注于个人/家庭/小团队私有化部署；**严禁引入商业套餐限制、卡密核销、运营风控面板或闭源客户端源码**。
- **版本唯一来源**：根目录 `VERSION`（`APP_NAME=MySSH Sync`、`APP_VERSION=x.y.z`），独立于 MySSH 桌面客户端版本号，发版同步 `Dockerfile`、`docker-compose.yml`、`README.md`、`CHANGELOG.md`。
- **公共镜像分发**：仅发布至 Docker Hub（`zhoujie218/myssh-sync:<精确版本>` 与 `latest`），不推送至私有 GHCR。
- **本地验证命令**：
  - `go vet ./... && go test -v -race ./...`
  - `docker build --build-arg APP_VERSION=1.0.0 -t zhoujie218/myssh-sync:1.0.0 .`
