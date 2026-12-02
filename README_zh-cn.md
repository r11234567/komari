# Komari 面板 Fork

本仓库是 [Komari Monitor](https://github.com/komari-monitor/komari) 的独立 Fork，用于自托管监测和管理运行 Komari Agent 的节点。

[English](README.md) · [本库文档](docs/README.md) · [更新日志](CHANGELOG.md) · [面板发布](https://github.com/r11234567/komari/releases) · [Agent 发布](https://github.com/r11234567/komari-agent/releases)

- [安装、升级和备份](docs/guides/deployment/README.md)
- [面板操作](docs/guides/operations/README.md)，包括实时流量观测和独立的流量账本
- [主题、插件和 API](docs/guides/integrations/README.md)
- [源码构建](docs/development/build.md)和[架构设计](docs/architecture/README.md)

下载[最新正式版](https://github.com/r11234567/komari/releases/latest)，或查看[四库发布流程](docs/development/release.md)了解新版如何固定已发布的 Web 和 Proto。对端 IP 取证、QGA 操作审计和取证归档属于 Dev 功能；第三方插件适配为实验性功能。延迟探测和图表可用，延迟告警尚未实现。

使用 [Linux 面板内一键更新](docs/guides/deployment/panel-updates.md)时，在 `komari.service` 环境中把 `KOMARI_UPDATE_SIGNING_PUBLIC_KEY` 设为以下 Ed25519 公钥：

```text
DBJvtAMgVyIzn2UKPWClDCilGxgXxAkQpf4cESz9BFs=
```

原始 32 字节公钥的 SHA-256 指纹：`91b2e2e20682fe336d8b3c070d32629796b46bb032312378a2f85ee8e42c499a`。

同一 Fork 的其他仓库：[Agent](https://github.com/r11234567/komari-agent) · [Web](https://github.com/r11234567/komari-web) · [协议](https://github.com/r11234567/komari-proto)。

[上游与移植来源](docs/upstream/README.md)单独记录官方文档和代码出处。[LICENSE](LICENSE) 和 [NOTICE](NOTICE) 保留原项目的版权与署名。
