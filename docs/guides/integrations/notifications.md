# Plugin notification compatibility and OTP delivery

`server.call("admin:sendNotification", {event: {event: "Login", ...}})` is
the official plugin contract. The handler also accepts this fork's flat event
payload. Both use the same notification routes; public RPC2 still rejects the
admin namespace and plugin calls still require approved `allowSystemRPC`.

The installed komari-otp-login 1.0.0 uses `Login` for both the code and the
successful-login message. This maps to the `login` notification route and all
its selected channels. Login messages are sent immediately, outside the alert
digest. The normal notification master switch and template still apply;
disabled notifications or empty routes currently return success without
delivery. Restoring payload compatibility does not establish trusted OTP
recipients or prove successful receipt.

A dedicated OTP credential channel should be a separate, explicitly configured
delivery boundary, with its own provider credentials and fixed trusted
recipient. It should deliver immediately with a bounded deadline, return an
explicit error when unconfigured or disabled, never fall back to alert routes,
and exclude OTP bodies from logs, audit records, digest queues and history.
Ordinary login-success alerts should remain on the existing login route.
Splitting by message-text matching would be unsafe: existing plugins label
both messages identically. A future dedicated OTP API should be opt-in and
retain the legacy API for unchanged third-party plugins.

This compatibility repair changes neither the plugin script nor its login or
session creation logic. It does not grant account/workspace 2FA authorization.
CI verifies accepted payloads, invalid-input redaction, admin-only access and
console error explanations without sending real notifications or login codes.

## 告警与摘要

各告警种类按 channel ID 选零个或多个渠道，已保存的插件渠道可以在插件尚未加载时保留。摘要默认关闭；启用时窗口默认 5 秒，可在 1–3600 秒配置。相同事件内容合并节点、不同内容分开。登录与定时报告立即投递。摘要刷新时按当前开关和渠道投递；单渠道失败不影响其他已选渠道。未刷出的内存摘要在进程崩溃时可能丢失。
