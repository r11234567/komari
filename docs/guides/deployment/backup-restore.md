# Backup restore boundaries

Restore imports Komari database files, cold telemetry, the export queue, themes,
plugins and plugin data, TLS files, notification data, and supported site assets.
Files outside the application layout remain available in the original ZIP.
Restored regular files are non-executable.

After a restore, review and approve plugins before enabling them. The archive
does not restore plugin approvals, installation receipts, or pending plugin
installation transactions. Plugin data is preserved, so upload the original
plugin package again if the package manager requests it.

Install cloudflared outside Komari's data directory. Put it on the service's
PATH or set KOMARI_CLOUDFLARED_BIN to the installed binary.

## 流量监测与临时授权

备份不包含独立的 `data/traffic-evidence/store.db`；宿主整目录备份也应排除该目录，以免将短期的对端证据长期留存。恢复后按[流量监测](../operations/traffic-monitoring.md)重新确认留存与上报。验证本机凭据和客户端注册，已有[临时 SSH](../operations/temporary-ssh.zh-CN.md)授予从生效状态重新确认，不从旧快照推定仍有权限。
