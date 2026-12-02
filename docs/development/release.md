# 发布和开发预发行

[源码构建](build.md)固定递归子模块和 npm 锁。四个仓库各自发布一个 GitHub 正式 `latest`，发布顺序为 **Proto → Agent → Web → Panel**。每个待发布仓库把 `chore(release): <正式标签>` 提交合进 `main` 即可，版本从提交标题读取，SHA 取自该次 CI。普通合并不发版。校验通过后上传到草稿，检查标签目标与完整资产，再推广为 `latest`。快照和开发预发行不会改写正式 `latest`。

| 顺序 | 工作流 | 发布时的依赖 |
| --- | --- | --- |
| Proto | `publish-stable.yml` | 无；发布 `vMAJOR.MINOR.PATCH`、协议归档和校验文件。 |
| Agent | `release.yml` | `third_party/komari-proto` 对应当前正式 Proto 的 tag 和 SHA；发布签名二进制、Host / rescue、镜像和 `release-pins.json`。 |
| Web | `publish-stable.yml` | 同一个 Proto；`src/config/agent-release.json` 固定当前正式 Agent 的 tag、SHA、两份安装器 SHA-256 和 QGA 能力；发布公共主题与系统 UI 两个独立 ZIP。 |
| Panel | `release.yml` | `third_party/komari-proto`、`third_party/komari-web` 及 Web 的嵌套 Proto 必须对应各自已发布的 tag 和 SHA。Panel 不把 Agent 版本作为发布依赖；测试夹具仍可固定 Agent 版本。 |

首次切换时，先合入四库的工作流，再发布 Proto。只把子模块更新到已发布标签的实际提交；先更新 Agent 并发布，再更新 Web 的 Proto 和安装器固定值并发布，最后更新 Panel 的两个子模块。安装器哈希从 Agent 发布标签所指提交的 `install.sh` 和 `install.ps1` 原始文件计算。若依赖的 `latest` 在审批或构建期间变化，重新审查并更新固定值。正式 tag 不移动、不复用；请启用仓库的正式标签保护，避免人工改写。

发版 PR 需在各仓库根目录的 `CHANGELOG.md` 加上唯一的 `## <正式标签>` 段落，按上一正式版写清重要变更、兼容性和升级注意事项。Squash 合并时保留标题，例如 `chore(release): v0.1.39`（Proto）、`chore(release): 2.4.9` 或 `chore(release): 2.4.9-fix1`（仅 Panel 支持 `-fixN`）。GitHub 自动追加的 `(#PR编号)` 可以保留。正式版工作流用对应段落生成 GitHub Release 说明；没有对应段落或内容为空会拒绝发布。

Proto 等待 CI；Agent、Web 和 Panel 等待同一个 SHA 的 CI 与 CodeQL。检查完成事件会自动接棒，不用手动运行发布工作流，也不用等待脚本轮询。候选必须仍是 `main` 顶端提交，发布期间先不要合入下一条提交。如果 CI 临时失败，重跑该次 CI；如果代码或依赖需要修正，以新的 `chore(release)` 提交作为候选。已经公开的同版本同 SHA 会跳过；遇到草稿、资产缺失或同版本 SHA 冲突时先排查状态。

Panel 仓库需要 Ed25519 PKCS#8 私钥 secret `KOMARI_UPDATE_SIGNING_KEY`（Base64）和对应 32 字节原始公钥变量 `KOMARI_UPDATE_SIGNING_PUBLIC_KEY`（Base64）。主机上的信任配置见[更新指南](../guides/deployment/panel-updates.md)。没有匹配签名的候选不能成为正式版。

Panel 发布前会下载上一正式版及其校验文件，用刚构建的候选二进制验证 systemd 升级和强制回滚，验证回滚恢复旧二进制、两条路径均保留登录和数据，并用持久卷验证 Docker 升级。候选清单验签与 systemd 换包事务分别验证。实际放行时还应记录上一版 Agent 连接和指标接收、Windows Agent 原地升级和休眠唤醒的实测结果；Docker 和 WSL 验证不替代真实节点的内核验证。

GitHub Release 和 GHCR 是两个渠道。Agent 和 Panel 会先测试版本镜像的 digest，再调整镜像 `latest`；若 GitHub 拒绝推广且仍指向上一版本，会恢复原镜像 digest。若结果不明确，先比对 GitHub 当前 tag、镜像 digest 和 `release-pins.json`；不要重跑或移动标签来消除差异。

发布说明将普通流量计量、计费和用量告警与 Dev 取证区分。对端 IP、QGA 操作审计和证据归档仍属于 Dev；监测开启后，符合异常条件的对端 IP 仍会按现有规则保留。第三方插件适配为实验性；延迟探测和图表仍可用，延迟告警未交付。

核对 [正式发行工作流](../../.github/workflows/release.yml)、[快照](../../.github/workflows/snapshot.yml)、[Linux 更新与回滚](../guides/deployment/panel-updates.md)。Agent Host 和签名辅助资产由 [Agent 发布文档](https://github.com/r11234567/komari-agent/blob/main/docs/development/release.md)维护。

[功能与迁移验收](testing.md)和[测试镜像](../../.github/workflows/test-image.yml)取代旧的 2.1.x 定版工作流。构建镜像前，CI 用[固定 Zig 下载和校验值](../../scripts/ci/setup-zig.sh)编译 Linux 二进制。Docker 构建读取 [cloudflared 版本](../../deploy/cloudflared/VERSION)与[各架构校验值](../../deploy/cloudflared/SHA256SUMS)；升级时两份文件须一起更新。
