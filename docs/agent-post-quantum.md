# 主控与 Agent 的后量子迁移

通过已认证的 `/bind` 可以复制包含面板 HTTPS 地址和 SHA-256 指纹的安装命令，再用终端显示的设备码批准登记。Linux systemd 和 Windows 会在登记后启动 Agent。现有节点可以复用原域名和 HTTPS 入口。

Docker 或外部反代场景，请在 **设置 → 网络接入** 核对 Komari 的直连代理 IP。信任列表保存后重启 Komari 生效。若当前入口的跨源保护已经阻止登录或二次验证，先通过可信监听入口登录，或用启动配置设置直连代理地址。不要把整个客户端网段加入信任列表。

Agent 和 Passkey 各有 HTTPS 地址修改及恢复自动检测入口。换 Agent 域名时需要给存量节点安排地址迁移；更换 Passkey 域名前确认备用登录方式可用，若超出原 RP ID 的范围，在新域名重新登记。

## 复用面板 HTTPS 入口

同源后量子 Agent 传输默认开启。Agent 继续访问原面板域名、443 和现有 HTTPS 证书。登记、续期、遥测和控制沿用 Connect。开启 Cloudflare Agent 代理时，终端和文件操作双向流沿用原生 gRPC。文件正文继续走原来的 HTTP 路由。主控通过同一域名的 `/api/agent-pq/handshake` 建立短期会话。通过 Agent 身份证明的会话自建连起最长复用 15 分钟，登记等未认证会话最多有效 1 分钟。

Agent 用独立核验的 ML-DSA-65 公钥验证绑定面板 HTTPS 来源的短期委派，握手由主控进程内独立的传输签名密钥签名。X-Wing HPKE 包含 ML-KEM-768，会话内按请求序号、方法、路径及方向派生 AES-256-GCM 密钥。每条请求仍验证原有 Agent 鉴权，长流会在记录层自动换钥。主控和 Agent 在现有 HTTP 请求与响应内加密业务头和正文，包括访问凭据、DPoP 和文件内容。代理仍能看到路由、长度、时序和 Cloudflare Access 自身的凭据。

代理需要把握手路径和 Agent 路由交给同一主控实例，保留外部 Host，按可信转发链传递 HTTPS 源协议和客户端地址。和主控位于同一宿主机的回环地址默认受信。跨容器或跨主机时，在 **设置 → 网络接入** 保存实际代理的 IP 或 CIDR 并重启，或继续使用启动参数 `komari server --trusted-proxies`。主控对握手执行按来源与全局限流和并发限制，已认证会话与未认证会话使用独立配额。主控重启或会话失效时，无正文的 `GET /ping` 自动重握一次，POST 和双向流由现有业务重连流程进行下一次请求。

Cloudflare 橙云部署沿用 [Agent gRPC 配置](guides/deployment/cloudflare.md)。[Cloudflare Access 会跳过原生 gRPC 流量](https://developers.cloudflare.com/network/grpc-connections/)，这两条 RPC 通过 Komari 自己的 Agent 凭据、DPoP 和工作区授权验证来控制访问。

1. 更新主控、Agent、Host 和 Rescue。用 Agent 实际访问的 HTTPS 地址打开 `/bind`，重新认证后复制 **SHA-256 指纹**。初次绑定会记住这个 HTTPS 地址。保持外层原有证书、端口和反代路由。已有传统节点的部署首次升级时会保留兼容，新部署默认关闭兼容。
2. 新节点使用安装器的指纹提示，或执行 `komari-agent login --endpoint https://panel.example.com` 并粘贴指纹。自动化可加 `--panel-fingerprint "$PANEL_SHA256"`。Agent 经 HTTPS 读取公钥、逐字节比对指纹并把验证后的公钥写入凭据。按原方式在网页批准设备验证码。
3. 已登记、受 Host 管理的 Linux 节点，在节点上运行以下命令，粘贴指纹并在网页批准原节点。Host 从现有安装获取 UUID、HTTPS 地址和服务账号，保留普通配置与历史，并在凭据获批后协调 Agent 和 Rescue 切换，恢复两项服务各自原来的启停状态。旧专用端口迁移时加 `--endpoint https://panel.example.com`。已有 Cloudflare Access 的同地址迁移沿用原服务令牌。

   ```sh
   sudo komari-host migrate-pq --manifest /etc/komari/services/komari-agent.json
   ```

4. 迁移中断时重跑同一命令。若旧版本已完成 ML-DSA-65 登记但日志显示 `enrollment identity differs from protected host trust`，同一命令在核验指纹后可补齐 Host 信任。重新启用 Rescue 时，在面板重新确认需要的配置。已安装且原本有本地授权的 Rescue 可复用，等 Agent 回执和 Rescue 心跳后核对生效。若旧审批显示过期，刷新后重新确认当前修订。涉及新增本机权限的操作仍按面板提示完成 PAM 授权。
5. 无 Host 的节点先停止 Agent，再以原服务账号及原配置路径执行 `komari-agent reauth --post-quantum`，批准后启动。只有旧静态令牌的节点用 `login`，在审批页选择原节点。
6. 逐节点验证上报、续期、终端、文件双向传输和 Rescue 心跳。全部需要保留的节点迁移后，在 **设置 → 网络接入 → 兼容传统 Agent** 关闭兼容，再验证一次。已使用指纹的 Agent 可验证签名轮换链，受 Host 管理的 Linux 节点由 root 定时任务独立核验轮换。

官方安装器在宿主机支持时优先用内置 ML-DSA-65 发布公钥验签；否则可使用内置 Ed25519 公钥核验支持指纹登记的安装包。指纹登记建立的通信仍走 ML-DSA-65 和 ML-KEM-768。没有兼容的签名正式版时，自动选择兼容的签名 Snapshot 并提示。已装 Rescue 沿用本地钉扎的发布者，钉扎 ML-DSA-65 时仍需要支持该算法的验签工具。自定义发行者可使用 `KOMARI_RELEASE_PQ_PUBLIC_FILE`。
## 已部署专用入口

本节供已部署专用入口的节点维护与迁移。该入口使用 TLS 1.3、HTTP/2、X25519MLKEM768 混合密钥交换和 ML-DSA-65 证书链。两种入口都使用 ML-DSA-65 Agent 身份、DPoP、续期回执与控制签名。Rescue 临时 SSH 的客户端直接连接节点 sshd，SSH 密钥交换和主机认证由节点及 SSH 客户端管理。

保留已有专用入口配置时，同源 HTTPS 入口可同时为迁移后的节点服务。确认旧专用入口上的节点已全部迁移后，再移除专用监听配置。

### 专用入口准备

1. 以同一 `komari-proto` 版本构建主控、Web、Agent、Host 和 Rescue，Go 使用 `.go-version` 锁定的版本。保留主控数据库、加密配置主密钥和已验证的历史归档密钥。记录每个 Agent 的 UUID、服务账号、凭据文件、状态文件及已批准的特权。
2. 建立独立的 ML-DSA-65 Agent CA。以下示例使用支持 ML-DSA 的 OpenSSL 3.5 或更高版本。CA 私钥留在离线签发机，主控只持有服务端私钥及证书链。将示例 DNS 名替换为 Agent 实际访问的域名。

   ```sh
   umask 077
   openssl req -new -x509 -newkey ML-DSA-65 -noenc -days 3650 \
     -keyout agent-ca.key -out agent-ca.pem -subj '/CN=Komari Agent CA' \
     -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
     -addext 'keyUsage=critical,keyCertSign,cRLSign'

   openssl req -new -newkey ML-DSA-65 -noenc \
     -keyout agent-tls-request.key -out agent-tls.csr -subj '/CN=agent.example.com'
   openssl pkey -in agent-tls-request.key -out agent-tls.key \
     -provparam ml-dsa.output_formats=seed-only
   printf '%s\n' 'subjectAltName=DNS:agent.example.com' \
     'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
     'extendedKeyUsage=serverAuth' > agent-tls.ext
   openssl x509 -req -in agent-tls.csr -CA agent-ca.pem -CAkey agent-ca.key \
     -CAcreateserial -days 90 -extfile agent-tls.ext -out agent-tls.pem
   openssl verify -purpose sslserver -verify_hostname agent.example.com \
     -CAfile agent-ca.pem agent-tls.pem
   ```

   主控加载 seed-only PKCS#8 格式的 `agent-tls.key`。签发目录以 `0700` 保护，部署时仅复制服务端证书及 seed-only 私钥。

3. 经独立可信渠道核对 CA 指纹并向各节点分发 `agent-ca.pem`。在 Linux 受 Host 管理的节点上，CA 必须由 root 控制且服务账号可读。主控设置以下变量。容器需发布专用 TCP 端口并挂载证书所在目录。负载均衡使用四层 TCP 透传，让主控进程完成 TLS 握手。ML-DSA-65 的 DPoP 请求头可超过 8 KiB，默认按 8 KiB 限制头部的七层代理会拒绝请求。主控专用监听器允许 64 KiB 请求头。

   ```sh
   KOMARI_AGENT_PQ_LISTEN=0.0.0.0:25874
   KOMARI_AGENT_PQ_CERT=/etc/komari/pq/agent-tls.pem
   KOMARI_AGENT_PQ_KEY=/etc/komari/pq/agent-tls.key
   KOMARI_PANEL_ORIGIN=https://panel.example.com
   KOMARI_AGENT_PQ_ALLOW_LEGACY=1
   ```

4. 发布团队保留现有 Ed25519 发布密钥及其 `*.release.json` 签名，独立生成 ML-DSA-65 发布签名密钥。发布和 Snapshot 工作流从 `KOMARI_RELEASE_PQ_SIGNING_KEY` secret 读取 Go ML-DSA-65 私钥种子的 Base64，从 `KOMARI_RELEASE_PQ_SIGNING_KEY_ID` 和 `KOMARI_RELEASE_PQ_SIGNING_PUBLIC_JSON` 读取公开参数。三项齐备时为同一二进制生成额外的 `*.release.pq.json`，并上传通过 preflight 核验的 `release-signing-key-pq.json`。传统节点继续读取 Ed25519 清单。后量子节点只读取相同版本的 ML-DSA-65 清单。通过独立渠道分发发布公钥文件，在后量子安装或更新时通过 `KOMARI_RELEASE_PQ_PUBLIC_FILE` 指定。安装脚本要求启用 ML-DSA-65 的 OpenSSL 3.5 或更高版本，已经迁移的 Host 使用 Go 内置验证器下载 Rescue。

证书续期时，在原 CA 下签发后替换服务端证书和私钥。主控在新握手时检查更新，最多每 5 秒读取一次。证书和私钥分批替换或文件暂时无效时继续使用上一个有效证书，并记录告警。已有 HTTP/2 连接继续运行。容器应挂载目录，使原子替换后的文件对进程可见。

### 专用入口分批切换

1. 先在一个测试节点停止 Agent 和已安装的 Rescue helper，解决 Host 待处理事务，备份状态文件。用新版安装器和独立分发的 `KOMARI_RELEASE_PQ_PUBLIC_FILE` 安装已验证的新程序。已安装 Rescue 的 Linux 节点将发布公钥放在 root 控制的绝对路径，协调升级会用它逐一验证 Agent、Host 和 Rescue，并保留服务原状态。确认两个服务均已停止，再用原服务账号与原本的状态路径执行下列命令。已有登记必须通过 `reauth` 保留 UUID。只有旧式静态令牌的节点可使用 `login`，由管理员在审批页选中原节点。生产节点的真实 UUID 应来自现有清单。

   ```sh
   export KOMARI_AGENT_PQ_CA=/etc/komari/pq/agent-ca.pem
   komari-agent --credentials-file /path/to/credentials.json \
     --privileged-state-file /path/to/privileged.json \
     reauth --pq-endpoint https://agent.example.com:25874
   ```

2. 管理员核对审批页的节点、签名钥及设备信息后绑定原节点。凭据文件会保存 CA 路径，后续运行会重新加载这份 CA。迁移会替换旧凭据并重置旧签名对应的特权审批，活动终端与文件操作需要重新发起。原节点数据和普通配置继续使用。
3. 受 Host 管理的 Linux 节点使用相同的 CA、原服务账号和 Agent UUID 更新 root 管理的信任。用审批页及独立发布密钥文件核对下列公钥。

   ```sh
   komari-host trust --migrate-pq --manifest /etc/komari/services/komari-agent.json \
     --endpoint https://agent.example.com:25874 --agent-id "$NODE_UUID" \
     --pq-ca /etc/komari/pq/agent-ca.pem --service-user "$ORIGINAL_SERVICE_USER" \
     --panel-key-id "$PANEL_KEY_ID" --panel-public-key "$PANEL_PUBLIC_KEY" \
     --release-key-id "$RELEASE_KEY_ID" --release-public-key "$RELEASE_PUBLIC_KEY"
   ```

4. 启动 Agent。核对原 UUID 的新上报及历史数据。重新批准 Host、特权配置和 Rescue 后，再启动并验证 Helper，确认隔离模式保留专用入口的地址和端口。分批执行直到每个要保留的节点均完成登记和报告。清除 `KOMARI_AGENT_PQ_ALLOW_LEGACY` 后重启主控，检查普通入口关闭 Agent 路由，已迁移节点能够重连。启动日志会报告尚未吊销的传统登记凭据数量。恢复备份时也应保留后量子监听与 CA，按需重新审批受影响节点。

## 证据归档

在归档主控使用 `komari server --diagnostic-archive /path/to/archive --diagnostic-node "$NODE_UUID" --diagnostic-receipt-key /path/to/forensic-receipt-v2.key`。可重复指定 `--diagnostic-node`。历史回执使用 `--diagnostic-legacy-receipt-public-key`，仍需写入经典回执的部署可指定 `--diagnostic-legacy-signing-key`。旧环境变量仍可用于原部署。

对新证据，`komari init-forensic-keys PRIVATE_DIRECTORY` 在权限 `0700` 的目录中生成 v2 密钥。离线保存 `forensic-recipient-v2.key`。归档主控在 `KOMARI_PANEL_DIAGNOSTIC_PQ_SIGNING_KEY` 指定回执签名文件 `forensic-receipt-v2.key`。已有 v1 归档通过 `KOMARI_PANEL_DIAGNOSTIC_LEGACY_RECEIPT_PUBLIC_KEY` 提供原 Ed25519 回执公钥（Base64）。读取旧信封仍需要原离线解密密钥。新版写入使用 Go 的 X-Wing HPKE、HKDF-SHA256、AES-256-GCM 和 ML-DSA-65 回执。X-Wing 的 HPKE 绑定随 IETF 草案实现，需要固定协议库和 Go 版本，验证互操作后再扩大发布。

在兼容窗口内保留 `KOMARI_PANEL_DIAGNOSTIC_SIGNING_KEY`，传统入口继续写 v1，专用入口配置 v2 签名文件后写 v2。缺少 v2 签名文件仅影响 v2 写入。关闭兼容后可撤下传统签名私钥，保留旧回执公钥供管理端导出历史归档。

用两个公开密钥运行 Host 的 `import-evidence`。下载全部密封分块及最后的清单，在离线主机用 `komari restore-evidence-stream` 指定 v2 回执公钥、离线接收者私钥和新输出路径。对比恢复前后的原件散列。历史 v1 归档保留原来的保护强度。

## 专项验证

从四库同版本的候选构建运行以下检查。真实 Agent 测试需要指向本次构建的二进制。握手对照包含纯 X25519、TLS 1.2、传统证书、错误 CA、明文及跨源请求。

   ```sh
   # komari-proto
   go test ./...

   # komari-agent
   go test ./...
   go test scripts/sign-helper-release.go scripts/sign-helper-release_test.go
   node --test scripts/ci/snapshot-assets.test.cjs

   # komari
   KOMARI_TEST_PQ_AGENT_BINARY=/absolute/path/to/komari-agent \
     go test ./cmd ./web/connect ./web/filemanager \
       -run 'PostQuantum|CompleteEvidenceStream' -count=1 -v
   ```

预生产逐节点验收应包含遥测断线恢复、实际终端输入输出及重连、双向文件内容、Host 和 Rescue 的安装及重批、凭据和授权吊销、已签名更新及证据离线恢复。Rescue 临时 SSH 若需作为独立后量子范围验收，还要在其 SSH 客户端和节点 sshd 上分别核对实际协商方法、主机身份及用户认证。
