# V2 插件 Agent 任务接口

目前可用的任务类型是 `cpuSteal.sample`，由面板和 Agent 共同注册。任务 payload 固定，结果为聚合 CPU 计数器。开发新的节点任务需要新增协议及实现，普通插件在包清单中声明使用已有任务。

## 最小包

`komari-plugin.json` 位于 ZIP 根目录。

```json
{
  "apiVersion": 2,
  "short": "cpu-diagnostics",
  "name": "CPU Diagnostics",
  "version": "1.0.0",
  "entry": "script.js",
  "agentTasks": ["cpuSteal.sample"]
}
```

将 JavaScript 代码打包为单一入口。宿主验证入口 SHA-256 后加载。运行期从内置模块取任务接口。

```js
const { agentJobs } = require("@komari/plugin-sdk");

function queueSample(selectedAgentId) {
  return agentJobs.create({ type: "cpuSteal.sample", nodeId: selectedAgentId });
}

function readSample(id) {
  return agentJobs.get(id);
}

function cancelSample(id) {
  return agentJobs.cancel(id);
}
```

`create` 返回 `{ id }`，`get` 返回任务的 `id`、`nodeId`、`status` 和成功时的 `sample`。采样数据包含 `observedAt`（RFC 3339 字符串）、`totalTicks` 和 `stealTicks`（十进制字符串）。使用两个采样的计数器差计算 CPU Steal。任务状态包括 `pending`、`cancelling`、`succeeded`、`denied`、`failed`、`cancelled` 和 `expired`。授权或输入错误抛出 JavaScript 异常。插件只能查询和取消自身运行实例的任务。结果保留两分钟，面板重启会清除在途任务与结果。

原始 CPU Steal Monitor 0.2.3 的旧版接口由包摘要和入口摘要共同识别。固定请求转换成同一任务，结果转换成原包理解的计数器行。旧插件通用 RPC 沿用原有权限约束。

## 管理员使用

1. 安装并审阅 ZIP。在插件管理的「Agent 目标」中核对包摘要、选中目标和确认授权。
2. 逐个登录目标节点，使用新版 `komari-host` 完成沙箱安装、自检和包级授权。面板显示每台 Agent 的本机审批和沙箱状态。
3. 撤权时可直接取消节点选择，或在目标主机撤销该包的本机许可。升级或回滚包后重新核对摘要并选择目标。

签名租约绑定 Agent、独立流、插件短名与包摘要、本机批准 ID、运行代次和期限。Agent 持久记录签名 nonce 后执行。断线关闭租约，已接受的任务不会用原 ID 重新派发。

## 验证已审阅的旧包

将审阅时保存的市场 ZIP 放在本机测试目录，用 `KOMARI_TEST_MARKET_DIR` 指定该目录。将 `KOMARI_TEST_LEGACY_CPU_ZIP` 指向其中的 CPU Steal Monitor 0.2.3 ZIP。

```sh
go test ./internal/plugin -run '^TestOriginal(Notification|Email|CPU)' -count=1 -v
go test ./internal/plugin ./web/connect -run 'TestPluginJob' -count=1 -v
```

上述用例用真实旧包验证六个渠道的注册与停用，向本机 HTTP 或 SMTP 服务投递测试消息，并检查 SMTP 的 STARTTLS 升级。SMTP 测试在独立进程启用测试证书信任。Agent 独立授权、目标范围、撤权和签名租约分别在服务端测试和 Linux 沙箱中检查。
