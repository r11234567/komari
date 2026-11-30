# QEMU Guest Agent 操作审计和本地证据导入

此模块观察来宾系统中 qemu-ga 自身记录的程序执行请求和文件打开请求。普通 ping 和状态查询不通知。记录说明请求抵达过 QGA，不能证明命令执行成功、文件内容被读走、操作者身份，或宿主机是否通过其他途径访问内存。日志等级、发行版配置、停机、journald 限流均会造成盲区；没有通知不能证明没有访问。

## 开启或撤销

Linux systemd 节点可在「添加节点」的安装命令中勾选「安装时一并准备 QGA 审计」，或在安装/升级参数中加 `--install-qga-audit`。安装器会在同一次真实 SSH 会话中调用下述授权步骤，无需安装后再登录一次。授权仅让本节点的 helper 可用；上报仍使用第 2 步的面板开关。普通升级不会主动授予或恢复已撤销的许可。若已完成安装时授权，直接从第 2 步开始。

1. Linux systemd 节点安装匹配版本的 Agent 和 komari-host，建立受保护的 v2 manifest 和面板信任。先在真实 SSH 终端运行 `sudo komari-host setup-qga-audit --manifest /etc/komari/services/komari-agent.json`，用登录账号完成 PAM 确认。安装的 socket 仅 root 可连；独立服务使用 DynamicUser 和 systemd-journal 组，不授予 Linux capabilities。本机许可绑定服务及节点 UUID，不随救援许可开启。
2. 在节点特权配置中选择 Linux root，开启「QGA 操作审计」并确认签名配置。在通知路由中为 QGA 选择已实际验证的接收渠道。每节点、每类操作每分钟通知首次请求；不同类分别提醒。通知有节点、观察时间和事件 ID，不附命令行、文件路径或内容。面板 worker 失败后重试；发送成功但写回前故障可能造成重复通知。通知队列保存 7 天。
3. 用 `systemctl status komari-system-helper.socket` 检查监听，用 `journalctl -u komari-system-helper -u komari-agent` 排查连接。QGA 自身应向 journal 记录 info 级操作。不要把 QGA 的原始日志粘到公共工单。断线重连仅回看最近五分钟；重新启用或 Agent 重启从当前时间开始。
4. 关闭面板开关即可停上报。本机可独立运行同一命令加 `--revoke`，立即撤销本机许可并停用 socket 和服务。Windows 不提供这个模块。升级旧安装后，在本机重跑第一步可更新原版服务的线程、内存限制；自定义过的 unit 不会自动覆盖。

本机 socket 正在监听，只说明入口可连接。helper_unavailable 表示 Agent 无法持续读取 helper；coverage_limited 表示有日志记录无法分类。两者通过 QGA 通知路由报告，均不是程序执行或文件访问的证据。如果 QGA 关闭日志或将日志输出到文件，journal 可能始终没有新条目；仅凭没有敏感操作通知，不能判断覆盖正常。监控不会创建业务 cgroup；QGA helper 使用 systemd 服务自身的内存、线程限制，与 Agent 隔离。

## 导入管理员已持有的文件

面板管理员在私有目录（0700）运行 `komari init-forensic-keys PRIVATE_DIRECTORY`。通过独立渠道交付输出的两个公钥；接收私钥留在受控离线恢复环境，面板服务只需要回执签名私钥。配置独立私有目录及以下环境变量，重启面板后生效：

- `KOMARI_PANEL_DIAGNOSTIC_NODES`：允许导入的节点 UUID，以逗号分隔，默认不允许；与审计通知开关独立。
- `KOMARI_PANEL_DIAGNOSTIC_ARCHIVE`：独立的 0700 归档目录，请设置磁盘配额和备份。
- `KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY`：0400 或 0600 的 forensic-receipt.key 路径。

节点管理员在直接 SSH 会话中运行：

```sh
sudo komari-host import-evidence --manifest /etc/komari/services/komari-agent.json \
  --file /path/to/existing-file --recipient-public-key "$RECIPIENT_PUBLIC" \
  --receipt-public-key "$RECEIPT_PUBLIC"
```

文件上限 32 MiB，分块加密；面板为收到的每个密文签发回执，最后一个归档保存加密的原文摘要和总块数。在线面板不能证明文件内容代表真实事件。仅在收到最后回执后 CLI 才报告上传完成。复制终端给出的 stream ID 和 SHA-256，独立保存。归档目录最多容纳 4096 个记录（每节点最多 1024 个），满时拒绝新写入，不覆盖旧文件。应在独立位置验证备份后按本地保存策略移出旧的完整流。

管理员可在面板归档页通过二次认证下载密文；批量恢复可使用受保护的归档卷备份。把同一节点、同一 stream 的所有 tar.gz 按文件名顺序交给：

```sh
komari restore-evidence-stream --receipt-public-key "$RECEIPT_PUBLIC" \
  --decryption-key-file /secure/forensic-recipient.key --output recovered.bin \
  /private/archive/NODEHEX-STREAMHEX-*.tar.gz
sha256sum recovered.bin
```

核对终端留存的摘要。缺块、错序、错密钥、已有同名输出都会失败。网页列出的是单块回执，不代表整份文件已验证。此流程没有远程选文件或内存采集接口。
