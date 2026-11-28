# 面板的协议依赖

[协议仓](https://github.com/r11234567/komari-proto/blob/main/docs/README.md)维护通用契约。面板 gitlink 在 `third_party/komari-proto`，嵌入 Web gitlink 在 `third_party/komari-web`，后者还含一个协议 gitlink。

1. 先让协议更新进入协议仓主分支，再更新独立 Agent 和 Web，最后更新面板的直接协议与 Web 引用。
2. `git submodule update --init --recursive` 后，`node scripts/ci/check-protocol.cjs --resolve-go` 验证 Go 的实际解析；Web 的检查验证 npm file link。面板与 Web 协议 SHA 必须一致。
3. 面板的流量 E2E 还需用对应的 Agent SHA，provenance 脚本检出后核对三方协议；凭据和工作区集成测试故意维护自己的固定样本。
4. 按实际 gitlink 记录来源。相同 tree 的分支头与 merge SHA 不需要只为了对齐展示做空 bump。
