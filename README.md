# Komari — panel fork

This is an independently maintained fork of [Komari Monitor](https://github.com/komari-monitor/komari), a self-hosted panel for nodes running the Komari Agent.

[简体中文](README_zh-cn.md) · [Fork documentation](docs/README.md) · [Changelog](CHANGELOG.md) · [Panel releases](https://github.com/r11234567/komari/releases) · [Agent releases](https://github.com/r11234567/komari-agent/releases)

- [Install, upgrade, and back up](docs/guides/deployment/README.md)
- [Operate the panel](docs/guides/operations/README.md), including live traffic monitoring and the separate traffic ledger
- [Use themes, plugins, and APIs](docs/guides/integrations/README.md)
- [Build from source](docs/development/build.md) and [understand the architecture](docs/architecture/README.md)

See the [latest stable Panel release](https://github.com/r11234567/komari/releases/latest). The [release process](docs/development/release.md) explains how new releases pin published Web and Proto builds. Peer IP evidence, QGA operation auditing, and forensic archives are Dev features; third-party plugin support is experimental. Latency charts are available; latency alerts are not yet implemented.

For [Linux in-panel updates](docs/guides/deployment/panel-updates.md), set `KOMARI_UPDATE_SIGNING_PUBLIC_KEY` in the `komari.service` environment to this Ed25519 public key:

```text
DBJvtAMgVyIzn2UKPWClDCilGxgXxAkQpf4cESz9BFs=
```

SHA-256 of the 32 raw public key bytes: `91b2e2e20682fe336d8b3c070d32629796b46bb032312378a2f85ee8e42c499a`.

Related fork repositories: [Agent](https://github.com/r11234567/komari-agent) · [Web](https://github.com/r11234567/komari-web) · [Protocol](https://github.com/r11234567/komari-proto).

See [upstream and porting sources](docs/upstream/README.md). Upstream copyright and attribution are preserved in [LICENSE](LICENSE) and [NOTICE](NOTICE).
