# RPC 与兼容边界

状态：现行。Connect 是面板、Agent 与浏览器的主契约。公开 `/api/rpc2` 仅开放维护中的第三方主题只读方法和心跳；实际允许名单以[注册实现](../../../web/rpc/jsonrpc)为准。内部 Bind 注册不等于对公开 RPC2 放行。旧 Agent HTTP 另行注册，遵循自身认证与兼容规则。旧 Agent WebSocket JSON-RPC、哪吒 Agent gRPC 和自动注册入口均已撤下。

新功能不通过遗留接口扩权。传输降级不得绕过鉴权、权限、审计或业务错误；第三方主题和管理员会话按[控制平面隔离](control-plane.md)处理。

[协议兼容矩阵](https://github.com/r11234567/komari-proto/blob/main/docs/contracts/compatibility.md) · [RPC 包维护入口](../../../web/rpc/jsonrpc/README.md)。
