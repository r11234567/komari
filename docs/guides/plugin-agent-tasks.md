# 插件的 Agent 任务

V2 插件在清单的 `agentTasks` 里声明任务。一个包可以声明多项。普通插件通过声明和调用使用宿主已注册的任务。任务的参数类型、结果类型和沙箱执行器随 Proto 和 Agent 发布。

以下清单声明两项只读任务。

```json
{
  "name": "Node checks",
  "short": "node-checks",
  "version": "1.0.0",
  "apiVersion": 2,
  "agentTasks": ["cpuSteal.sample", "ipqa.readSnapshot"]
}
```

```js
const { agentJobs } = require("@komari/plugin-sdk");

function requestSnapshot(nodeId) {
  return agentJobs.create({ type: "ipqa.readSnapshot", nodeId, params: {} }).id;
}

function readSnapshot(id) {
  const job = agentJobs.get(id);
  if (job.status === "succeeded") {
    return JSON.parse(job.snapshot.snapshotJson);
  }
  return job;
}
```

`get` 和 `cancel` 接受本次插件实例创建的任务 ID。CPU 计数器使用十进制字符串，避免 JavaScript 整数精度损失。当前任务结果在面板中保留两分钟。调用被取消、批准撤回或插件卸载时，宿主停止相关任务。插件可根据返回的任务状态安排下一步操作。

## 在节点启用

1. 在管理后台审核插件包，再从「Agent 目标」选择明确的运行节点。
2. 在每台目标节点上通过直连 SSH 登录 Linux root Agent 的宿主。先完成 Rescue Helper 所用的本机信任和 PAM 前置配置，确保发行版的 `pamtester` 已安装。使用受信的 `komari-host` 和该 Agent 的受保护清单安装并自检沙箱。
3. 按插件 ID、包 SHA-256 和任务逐项授权。重复执行授权命令并加上 `--revoke` 即可撤权。包摘要更新后，给新包重新选择目标并逐项批准。

```sh
sudo komari-host setup-plugin-sandbox --manifest "$manifest"
sudo komari-host authorize-plugin-job --manifest "$manifest" \
  --plugin node-checks --sha256 "$package_sha256" --task ipqa.readSnapshot
```

Agent 以 Linux root 服务运行以读取安装信任和本机审批。执行任务时，沙箱中的进程使用受限 UID 和 GID。两个任务都使用独立的下发流，并且沙箱关闭网络。

IPQA 当前使用节点管理员准备的 JSON 快照。把需共享的对象写入 `/etc/komari/services/<agent-service>.ipqa-snapshot.json`，限制为 16 KiB，由 root 拥有且权限为 `0600`。任务只接收这个固定文件的数据。节点应使用原子替换更新快照。旧版 IPQA 插件的告警和历史归档流程需要自己的 V1 转译。

## 扩展注册任务

为新增任务定义稳定的协议枚举值和类型化请求与结果，将契约登记在 Proto 的 `pluginjob` 包。Agent 登记匹配的执行器、受信工具能力和沙箱入口。正式发布前覆盖参数和输出校验、任务批准、撤权、节点隔离、超时及实际沙箱。需要兼容旧包时，登记经验证的包摘要、入口摘要和对应转译。旧包中涉及宿主操作的调用必须映射到已登记的任务。
