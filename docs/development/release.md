# 发布和开发预发行

[源码构建](build.md)固定递归子模块和 npm 锁。先验证同一来源的两套前端、Go 二进制、镜像与服务更新，再发布。正式 tag 不移动，开发预发行不替换正式 latest。发布材料注明提交、协议和 Web SHA，区别可升级的正式发行与开发快照。

核对 [正式发行工作流](../../.github/workflows/release.yml)、[快照](../../.github/workflows/snapshot.yml)、[Linux 更新与回滚](../guides/deployment/panel-updates.md)。Agent Host 和签名辅助资产由 [Agent 发布文档](https://github.com/r11234567/komari-agent/blob/main/docs/development/release.md)维护。

[功能与迁移验收](testing.md)和[测试镜像](../../.github/workflows/test-image.yml)取代旧的 2.1.x 定版工作流。构建镜像前，CI 用[固定 Zig 下载和校验值](../../scripts/ci/setup-zig.sh)编译 Linux 二进制。Docker 构建读取 [cloudflared 版本](../../deploy/cloudflared/VERSION)与[各架构校验值](../../deploy/cloudflared/SHA256SUMS)；升级时两份文件须一起更新。
