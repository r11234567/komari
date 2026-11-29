# 部署指南

1. 从 [Fork 发布页](https://github.com/r11234567/komari/releases)选择面板版本。Linux 使用本仓[安装脚本](../../../install-komari.sh)；安装前检查脚本，交互中核对仓库、版本、存储路径和服务账户。Docker 使用 `ghcr.io/r11234567/komari:<version>`，固定发布版本并持久化 `/app/data`。
2. 设置 HTTPS 和可信代理。看 [Nginx](nginx.md)、[Cloudflare](cloudflare.md)以及[公共主题域隔离](public-theme-origin.md)。部署 CrowdSec 用[集成示例](crowdsec.md)。
3. 用 [Agent 安装与设备注册](https://github.com/r11234567/komari-agent/blob/main/docs/guides/service-startup.md)核对平台、账户和启动。新节点由浏览器批准。
4. 升级前[备份并检查恢复条件](backup-restore.md)，先更新面板再更新 Agent。Linux 原生安装见[面板更新与回滚](panel-updates.md)；保留现有设备凭据。仍用旧 Passkey 插件时先准备备用登录，按[迁移说明](../operations/passkeys.md)操作。
5. 从上游 Komari 或 Lite 搬迁时，使用[数据库迁移](database-migration.md)导入源面板备份。
