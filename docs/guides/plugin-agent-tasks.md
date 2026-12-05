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

`get` 和 `cancel` 接受本次插件实例创建的任务 ID。CPU 计数器使用十进制字符串，避免 JavaScript 整数精度损失。任务从提交起在面板中最多保留五分钟。调用被取消、批准撤回或插件卸载时，宿主停止相关任务。插件可根据返回的任务状态安排下一步操作。

## 在节点启用

1. 在管理后台审核插件包，再从「Agent 目标」选择明确的运行节点。
2. 在每台目标节点上通过直连 SSH 登录 Linux root Agent 的宿主。先完成 Rescue Helper 所用的本机信任和 PAM 前置配置，确保发行版的 `pamtester` 已安装。使用受信的 `komari-host` 和该 Agent 的受保护清单安装并自检沙箱。
3. 按插件 ID、包 SHA-256 和任务逐项授权。重复执行授权命令并加上 `--revoke` 即可撤权。包摘要更新后，给新包重新选择目标并逐项批准。

```sh
sudo komari-host setup-plugin-sandbox --manifest "$manifest"
sudo komari-host authorize-plugin-job --manifest "$manifest" \
  --plugin node-checks --sha256 "$package_sha256" --task ipqa.readSnapshot
```

Agent 以 Linux root 服务运行以读取安装信任和本机审批。所有任务都使用独立的签名下发流，沙箱中的进程使用受限 UID 和 GID。CPU 和 IPQA 关闭网络。解锁探测使用专用的出站代理，只访问节点管理员显式配置的公网目的地。

### IPQA

上面的快照示例使用 `ipqa.readSnapshot`。将节点管理员生成的 JSON 写入 `/etc/komari/services/<agent-service>.ipqa-snapshot.json`，限制为 16 KiB，由 root 拥有且权限为 `0600`。在同一目录写临时文件并原子替换，确保 Agent 每次读取完整快照。

```json
{
  "version": 1,
  "alerts": [{"time": "2026-12-03T00:05:00Z", "level": "WARNING", "message": "IPQA alert", "protocol": "v4"}],
  "archives": [{"protocol": "v4", "filename": "2026-12-03_080000.json", "modifiedAt": "2026-12-03T00:00:00Z", "report": {}}]
}
```

原版 `ipqa-alert-report` 0.2.6 和 V2 的 `ipqa.readArchive` 使用 `/etc/komari/services/<agent-service>.ipqa-export/`。在节点通过 `komari-host sync-ipqa-export --manifest <安装清单> --source <IPQA 数据目录>` 生成导出，可按 Agent 沙箱文档配置 systemd 定时同步。授权时选 `ipqa.readArchive`。导出目录由 root 拥有，权限为 `0700`，日志和归档文件权限为 `0600`。日志示例为 `2026-12-03 08:05:00|ipv4|IPQA alert`，时间列使用节点 Agent 配置的时区。具体格式和大小限制见[归档导出](../development/plugin-agent-jobs.md#ipqa-archive-export)。

## 解锁检测

V2 插件可用 `agentJobs.create({ type: "mediaUnlock.probe", nodeId, params })` 发起探测。原版 `unlock-test` 通过 V1 转义层映射到同一任务。请按 Agent 沙箱文档在每个节点预置并校验 MediaUnlockTest、配置出站域名，再通过直连 SSH 授权 `mediaUnlock.probe`。

## 扩展注册任务

为新增任务定义稳定的任务名、版本和类型化请求与结果，将契约登记在 Proto 的 `pluginjob` 包。Agent 登记匹配的执行器、受信工具能力和沙箱入口。正式发布前覆盖参数和输出校验、任务批准、撤权、节点隔离、超时及实际沙箱。需要兼容旧包时，在通用 V1 层声明旧操作的输入验证和结果投影，并映射到已登记、节点侧已授权的任务。
