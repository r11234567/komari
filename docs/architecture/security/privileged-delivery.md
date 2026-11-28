# Agent 特权交付

状态：现行。服务端保存期望配置，Agent 的本地生效和面板确认分别观察。在线普通设置不能覆盖本机否决，也不能代替管理员授权。

1. 面板创建新的期望修订并为目标安装签发交付。安装范围、修订、Nonce 和规范化摘要绑定授权；重放、错误安装或摘要不符应拒绝。
2. Agent 校验请求和当前修订。需要本机批准的运行身份变更由本机安全入口执行；保存不代表已生效。
3. Agent 上报实际观察结果，Server 只按匹配修订接受；版本冲突、回滚与过期应明确呈现，不静默使用旧配置。
4. 兼容读取只为升级旧安装，不获得交付新特权的权力。不可用或不支持时保留现有安全状态，管理员按现场检查和恢复流程处理。

操作见[配置下发](../../guides/operations/agent-configuration.md)，Wire 和签名上下文见[协议规范](https://github.com/r11234567/komari-proto/blob/main/docs/contracts/privileged-delivery.md)，权限见 [Agent 指南](https://github.com/r11234567/komari-agent/blob/main/docs/guides/privileges.md)。[旧阶段状态与失败复盘](../../history/README.md)。
