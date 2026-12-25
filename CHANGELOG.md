# Changelog

All notable changes to **MySSH Sync Server (Community Edition)** are documented in this file.

## [Unreleased]

## [1.2.16] - 2026-12-25

### Fixed
- **修复退出登录与同机重装导致的幽灵重复设备堆积问题**：
  - `POST /api/v1/auth/logout` 吊销刷新令牌时同步下线对应同步设备并断开 WebSocket，退出即释放活跃设备名额。
  - 同一账号下使用相同电脑名与系统平台重新登录时，自动下线并替换旧 `device_id` 记录（泛用默认名不受影响），确保同一台电脑只占 1 条活跃设备会话。
  - 服务启动时自动幂等清理历史遗留的同账号同机重复设备（每台电脑仅保留最新同步的 1 条）。

### Improved
- **文档与社区完善**：补充 [LINUX DO](https://linux.do/) 社区友链与鸣谢，Docker 部署文档默认推荐使用 `zhoujie218/myssh-sync:latest`（同时提供 `1.2.16` 精确版本标签）。

## [1.0.0] - 2026-12-25

### Added
- **首个开源社区版正式发布（零明文多账号同步服务端）**：
  - 纯 Go + SQLite（零 CGO、单容器约 20 MB）构建，内置零外链现代化 Web 管理台（支持明暗主题与移动端适配）。
  - 端到端加密多账号隔离架构：客户端基于 `(password, client_salt, kdf_iterations)` 本地派生 `AuthKey` 与 `SyncKey`，服务端仅对 `AuthKey` 执行 Argon2id 二次哈希存库并盲存密文，永远无法获知用户明文密码与主机私钥。
  - 支持乐观锁并发冲突自动合并（`base_version`）、30 秒一次性票据 WebSocket 毫秒级实时同步、设备清单与远程一键踢下线、TOTP 两步验证（2FA）。
  - 内置可视化自动定时备份（默认每日 03:30，保留 10 天）与 `.tar.gz` 压缩归档一键备份/下载/上传还原（SHA-256 + SQLite 完整性校验 + 还原前自动保护快照与失败回滚）。
  - 支持自由切换注册策略（开放注册 / 邀请码注册 / 关闭注册）、内置零外链 SVG 算术验证码、多账号批量管理与清理旧快照后自动 `VACUUM` 缩容。
  - 发布公共 Docker Hub 镜像 `zhoujie218/myssh-sync:1.0.0` 与 `latest`。
