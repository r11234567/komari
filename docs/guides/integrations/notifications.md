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

## 延迟异常

在「延迟监测告警 → 延迟异常」为节点和任务设置规则，并在通知渠道设置中为「延迟」选择接收渠道。固定基线使用手填上下限，自适应基线使用当前判定窗口之前的成功样本学习基线，再按允许下降和上升的百分比计算上下限。平均延迟触及或越过边界时告警。超时样本由丢包规则处理。

恢复需要平均延迟回到范围内，成功样本数量至少达到最低要求和预计样本数的 80%，且靠近窗口两端。自适应基线在异常期间冻结，恢复后等待一个完整窗口，随后仅在全部有效样本处于范围内时缓慢更新。使用只保存聚合统计值的指标库时，初始基线取各时间桶均值的样本数加权中位数。
