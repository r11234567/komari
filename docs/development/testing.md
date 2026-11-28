# 测试入口

- 常规组件：先按[构建说明](build.md)生成内嵌 Web，再运行 `go test ./...`；旧数据库迁移使用 `go test -tags metric_legacy_fixture ./...`。CI 在 [component-checks](../../.github/workflows/component-checks.yml)运行组件与 Web 检查。
- GeoIP 的 HTTP 提供商默认用固定应答测试。需要联通外部提供商或验证 MaxMind 下载时，运行 `KOMARI_TEST_LIVE_GEOIP=1 go test ./utils/geoip -run TestLiveGeoIP`。
- 流量： [traffic-evidence-e2e](../../.github/workflows/traffic-evidence-e2e.yml)在相关 PR 和手动触发时验证真实采集 → 面板 → 浏览器，使用锁定 Agent、Web、协议。不要以管理 API 的模拟记录代替真实网卡验收。
- [功能 E2E](../../.github/workflows/feature-e2e.yml)是独立的手动入口；[Host 审批 E2E](../../.github/workflows/host-approval-e2e.yml)保持自身触发和固定依赖。可重现的脚本在 [scripts/ci/e2e](../../scripts/ci/e2e)。
- 本机先做静态检查和组件回归，再跑相应平台的浏览器或真实部署。[验收场景](acceptance.md)。
