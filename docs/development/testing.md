# 测试入口

- 常规组件：先按[构建说明](build.md)生成内嵌 Web，再运行 `go test ./...`；旧数据库迁移使用 `go test -tags metric_legacy_fixture ./...`。CI 在 [build.yml](../../.github/workflows/build.yml)中并行运行前端打包、全量单元测试、MySQL/PostgreSQL 集成测试及内嵌 UI 编译验证。
- GeoIP 的 HTTP 提供商默认用固定应答测试。需要联通外部提供商或验证 MaxMind 下载时，运行 `KOMARI_TEST_LIVE_GEOIP=1 go test ./utils/geoip -run TestLiveGeoIP`。
- 可重现的 E2E 脚本保留在 [scripts/ci/e2e](../../scripts/ci/e2e)，按需在本地或测试环境手动运行。
- 本机先做静态检查和组件回归，再跑相应平台的浏览器或真实部署。[验收场景](acceptance.md)。
