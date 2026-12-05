# 插件的 Agent 任务

V2 插件在清单的 `agentTasks` 里声明任务。一个包可以声明多项。任务参数和结果由 Proto 定义，任务在 Linux Agent 上执行。

## 通用探测

用 `proc.sample` 获取 CPU 计数，用 `http.probe` 发送批量 HTTP 请求，用 `tcp.probe` 测试公网 TCP 80/443，用 `export.read` 读取命名导出中的普通文件。这些任务由普通 Linux Agent 直接执行。插件在 JS 中处理业务规则和结果。一批 HTTP 探测最多发出 64 次请求，重定向也计数。

节点管理员在 Agent 的 JSON 配置中设置 `"enable_plugin_probes": true`，并通过正常注册流程固定面板的 ML-DSA-65 公钥。需要文件时，在 `"plugin_exports"` 中配置导出名到本机目录的映射，再在插件清单的 `agentExports` 中声明允许使用的导出名。`export.read` 只读取已知相对路径的普通文件，暂无目录列表接口。时间戳归档可以额外导出一个固定文件名的索引，插件先读取索引再按路径读取文件。

面板审核插件包以后，在「Agent 目标」勾选要启用的可用节点，保存时做一次二次验证。展开「不可用节点与准备指引」可查看缺失能力。节点丢失能力时暂停，原选择会保留。

## 旧版内置任务

以下清单声明两项只读任务。

```json
{
  "name": "Node checks",
  "short": "node-checks",
  "version": "1.0.0",
  "apiVersion": 2,
  "agentTasks": ["cpuSteal.sample", "ipqa.readArchive"]
}
```

```js
const { agentJobs } = require("@komari/plugin-sdk");

function listIPQAArchives(nodeId) {
  return agentJobs.create({ type: "ipqa.readArchive", nodeId, params: { list: true } }).id;
}

function readIPQAArchives(id) {
  const job = agentJobs.get(id);
  if (job.status === "succeeded") {
    return job.archive.list;
  }
  return job;
}
```

`get` 和 `cancel` 接受本次插件实例创建的任务 ID。CPU 计数器使用十进制字符串，避免 JavaScript 整数精度损失。调用被取消、批准撤回或插件卸载时，宿主停止相关任务。插件可根据返回的任务状态安排下一步操作。

## 在节点启用

1. 在管理后台审核插件包。
2. 在每台目标节点上通过直连 SSH 登录 Linux root Agent 的宿主。先完成 Rescue Helper 所用的本机信任和 PAM 前置配置，确保发行版的 `pamtester` 已安装。使用受信的 `komari-host` 和该 Agent 的受保护清单安装并自检沙箱。
3. 按插件 ID、包 SHA-256 和任务逐项授权。重复执行授权命令并加上 `--revoke` 即可撤权。包摘要更新后需要重新批准。
4. 完成节点设置后，从面板「Agent 目标」勾选要启用的节点。包 SHA-256 和每台机器的准备命令也在这里查看。

```sh
sudo komari-host setup-plugin-sandbox --manifest "$manifest"
sudo komari-host authorize-plugin-job --manifest "$manifest" \
  --plugin node-checks --sha256 "$package_sha256" --task ipqa.readArchive
```

这些旧版执行器由 Linux root 服务读取安装信任和本机审批，再以受限 UID 和 GID 在沙箱里运行。CPU 和 IPQA 关闭网络。旧版解锁探测使用专用的出站代理，只访问节点管理员显式配置的公网目的地。

### IPQA

原版 `ipqa-alert-report` 0.2.6 和 V2 的 `ipqa.readArchive` 使用 `/etc/komari/services/<agent-service>.ipqa-export/`。在节点通过 `komari-host sync-ipqa-export --manifest <安装清单> --source <IPQA 数据目录>` 生成导出，可按 Agent 沙箱文档配置 systemd 定时同步。授权时选 `ipqa.readArchive`。导出目录由 root 拥有，权限为 `0700`，日志和归档文件权限为 `0600`。日志示例为 `2026-12-03 08:05:00|ipv4|IPQA alert`，时间列使用节点 Agent 配置的时区。具体格式和大小限制见[归档导出](../development/plugin-agent-jobs.md#ipqa-archive-export)。

基于 `ipqa.readSnapshot` 的 V2 插件，参见[内置任务的快照接口](../development/plugin-agent-jobs.md#其他内置任务)。

## 解锁检测

V2 插件可用 `agentJobs.create({ type: "mediaUnlock.probe", nodeId, params })` 发起探测。原版 `unlock-test` 通过 V1 转义层映射到同一任务。在节点上用 `sudo komari-host install-media-unlock --manifest "$manifest"` 安装受信版本。可加 `--preset ai` 初始化 AI 目的地配置，或按 Agent 沙箱文档配置需要的出站域名，再通过直连 SSH 授权 `mediaUnlock.probe`。

## 扩展注册任务

为新增任务定义稳定的任务名、版本和类型化请求与结果，将契约登记在 Proto 的 `pluginjob` 包。Agent 登记匹配的执行器、受信工具能力和沙箱入口。正式发布前覆盖参数和输出校验、任务批准、撤权、节点隔离、超时及实际沙箱。需要兼容旧包时，在通用 V1 层声明旧操作的输入验证和结果投影，并映射到已登记、节点侧已授权的任务。
