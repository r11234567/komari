# V2 插件 Agent 任务接口

面板和 Agent 共同注册 `cpuSteal.sample`、`ipqa.readSnapshot`、`ipqa.readArchive` 和 `mediaUnlock.probe`。插件在包清单中声明使用已有任务。开发新的节点任务需要注册参数、结果和执行器。

插件代码在[面板 Worker](plugin-v1-compatibility.md#panel-worker)中运行。SDK 通过宿主管道提交结构化参数。任务授权、节点选择、租约签名和结果检查由面板执行。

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

清单中的 `cpuSteal.sample` 等价于 `cpuSteal.sample@1`。声明其他任务版本时使用
`任务名@版本号`，同时在 `agentJobs.create()` 传入对应的 `version`。面板和
Agent 按任务名及版本检查能力和审批。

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

`create` 返回 `{ id }`，`get` 返回任务的 `id`、`nodeId`、`type`、`version`、`status` 和成功时的 `sample`。采样数据包含 `observedAt`（RFC 3339 字符串）、`totalTicks` 和 `stealTicks`（十进制字符串）。使用两个采样的计数器差计算 CPU Steal。任务状态包括 `pending`、`cancelling`、`succeeded`、`denied`、`failed`、`cancelled` 和 `expired`。授权或输入错误抛出 JavaScript 异常。插件只能查询和取消自身运行实例的任务。从任务提交起最多保留七分钟，面板重启会清除在途任务与结果。

清单可用 `cpuSteal.sample@1` 声明版本，调用 `create` 时传 `version: 1`。旧写法省略版本时选择 v1。

V1 宿主按固定的旧版 CPU 采样请求转译成同一个任务，并把结果投影为旧协议的计数器行。授权与结果绑定审批包和本次实例，同一种旧请求可由不同插件或版本调用。

## 其他内置任务

| 任务 | `create` 的 `params` | 成功结果 |
| --- | --- | --- |
| `ipqa.readSnapshot` | `{}` | `snapshot.snapshotJson` 保存节点管理员提供的 JSON。 |
| `ipqa.readArchive` | 三选一，`{alerts:{startEpoch:"…",endEpoch:"…"}}`、`{list:true}` 或 `{read:{files:[{ipFamily:4,name:"2027-01-15_080000.json"}]}}`。 | `archive` 包含观测时间与对应的 `alerts`、`list` 或 `read`。清单包含文件名、大小和修改时间。 |
| `mediaUnlock.probe` | `groups` 为不重复的 0 至 11 组号，`ipMode` 为 `4`、`6` 或 `0`（两者）。 | `services` 包含 `observedAt` 和 `services` 数组。每项包含 `group`、`ipFamily`、`service`、`status`，以及可选的 `subgroup`、`region`。 |

解锁组号从 0 开始，按顺序是 Globe、Taiwan、HongKong、Japan、Korea、NorthAmerica、SouthAmerica、Europe、Africa、SouthEastAsia、Oceania、AI。`status` 使用 Proto 的 `MEDIA_UNLOCK_STATUS_AVAILABLE`、`MEDIA_UNLOCK_STATUS_UNAVAILABLE`、`MEDIA_UNLOCK_STATUS_RESTRICTED`、`MEDIA_UNLOCK_STATUS_BANNED`、`MEDIA_UNLOCK_STATUS_ERROR` 枚举。双栈请求可能只有一族结果。单项错误和任务失败分别由服务状态和任务状态表示。

```js
const { agentJobs } = require("@komari/plugin-sdk");
const { id } = agentJobs.create({
  type: "mediaUnlock.probe",
  nodeId: selectedAgentId,
  params: { groups: [11], ipMode: 4 },
});
```

## 管理员使用

1. 安装并审阅 ZIP。在插件管理的「Agent 目标」中核对包摘要、选中目标和确认授权。
2. 逐个登录目标节点，使用新版 `komari-host` 完成沙箱安装、自检和包级授权。面板显示每台 Agent 的本机审批和沙箱状态。
3. 撤权时可直接取消节点选择，或在目标主机撤销该包的本机许可。升级或回滚包后重新核对摘要并选择目标。

签名租约绑定 Agent、独立流、插件短名与包摘要、本机批准 ID、运行代次和期限。Agent 持久记录签名 nonce 后执行。断线关闭租约，已接受的任务不会用原 ID 重新派发。

新版 Agent 使用任务名与 schema 版本声明支持范围和本机授权。已有 v1 本机授权可用于同一任务的版本化信封。参数最多 4 KiB，结果最多 64 KiB，按已注册的消息类型验证。增加任务时注册参数和结果 schema、Agent 沙箱执行器与 Rescue helper 能力，无需扩展核心租约的枚举或 oneof。旧 Agent 继续使用已有三个固定任务的编码。

版本化任务的 `get` 还可返回 `errorCode`，例如 `LOCAL_APPROVAL_REQUIRED`、`PROBE_FAILED` 或 `INVALID_RESULT`。Agent 的原始错误和主机路径不会进入此字段。

## IPQA archive export

原版 IPQA Alert Report 和 V2 `ipqa.readArchive` 使用同一导出目录。节点管理员将愿意提供的记录定期导出至
`/etc/komari/services/<服务名>.ipqa-export/`，根目录须归 root 所有、权限为 `0700`。
可选的 `alerts.log` 保留 IPQA 管道符分隔的日志行，首列为 `YYYY-MM-DD HH:MM:SS`，例如 `2026-12-03 08:05:00|ipv4|IPQA alert`。
时间列应使用 Agent 服务配置的时区。源文件使用其他时区时，导出程序应转换时间列。
档案置于 `v4/` 和 `v6/`，名为 `YYYY-MM-DD_HHMMSS.json`。
文件须为 root 所有的 `0600` 普通文件。导出时用同目录临时文件再原子替换。
每个请求最多列出 256 项或读取 8 项。每份 JSON 上限 16 KiB，单次记录或档案内容上限 46 KiB。
日期查询窗口最多八天，原始日志上限 512 KiB。节点接收时间区间、地址族及档案名，读取与解析由内置执行器完成。

流媒体探测需要把节点架构对应的已固定校验和的 MediaUnlockTest 安装到
`komari-host` 同目录，文件名 `media-unlock-test`、权限 `0755`。
在服务策略目录放置 root 管理的 `<服务名>.media-unlock.json`，用
`{"hosts":["目标域名"]}` 列出字面域名。沙箱只通过该策略访问核准的公网 HTTPS 目标。

## 验证已审阅的旧包

将审阅时保存的市场 ZIP 放在本机测试目录，用 `KOMARI_TEST_MARKET_DIR` 指定该目录。将 `KOMARI_TEST_LEGACY_CPU_ZIP` 指向其中的 CPU Steal Monitor 0.2.3 ZIP。

```sh
go test ./internal/plugin -run '^TestOriginal' -count=1 -v
go test ./internal/plugin ./web/connect -run 'TestPluginJob' -count=1 -v
```

`scripts/ci/fetch-v1-plugin-fixtures.py` 可重新下载固定目录版本的 30 个 ZIP。回归涵盖高危包拒绝、通知渠道、通用权限边界和三类 V1 任务转译。通知测试使用本机 HTTP 或 SMTP 服务，STARTTLS 从独立进程启用测试证书信任。Agent 审批、节点范围、撤权和签名租约也在服务端测试中检查。

安装 Web 子模块依赖和 Playwright Chromium 后，设置 `KOMARI_TEST_V1_BROWSER` 为 `scripts/ci/v1-plugin-pages.mjs` 的绝对路径，再执行 `go test ./web/api/admin -run '^TestOriginalV1AdminPagesUseOnlyTheirApprovedBridgeMethods$' -count=1 -v`。该用例用隔离 iframe 加载原包管理页。独立 Web 工作区可用 `KOMARI_TEST_WEB_ROOT` 指定绝对路径。
