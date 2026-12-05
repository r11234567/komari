# V1 plugin compatibility

The panel loads the original V1 ZIP, including its JavaScript, CommonJS
modules and page assets. Compatibility is implemented at the host API boundary.
The built-in V1 operation table in `internal/plugin/legacy_rpc.go` resolves
calls by method. A plugin needs an approved `allowSystemRPC` grant to reach it.
Use the same operation handler for every package that sends a compatible call.

| V1 API | Host behavior |
| --- | --- |
| `server.registerNotificationChannel` | Registers the original channel ID. Event node data is projected to ordinary notification fields. Plugin channels cannot receive login notifications. |
| `server.call` for metadata or monitoring | Dispatches explicit read methods with a guest principal. Private-site monitoring requires an additional package grant. |
| `admin:listClients` | Reads a bounded projection of visible nodes. Fields include display, hardware and billing information. |
| `admin:sendNotification` | Accepts the legacy flat event and nested event envelope. The host extracts node UUIDs, discards other node fields and verifies that the UUIDs are visible and unique. Login events are reserved. Event size and rate are bounded. |
| `admin:exec`, `admin:getTaskById` and `admin:getTaskResultsByTaskId` | The host resolves supported requests to `cpuSteal.sample`, `mediaUnlock.probe` or `ipqa.readArchive`. Results are scoped to the reviewed package, runtime generation and selected nodes. The Agent receives the registered task and typed parameters. |
| Legacy Agent connection hooks | Observe aggregate visible node presence with the same monitoring access. The host supplies a synthetic connection ID. |

The active package's approval card has two separate data permissions. On a
private site, enable monitoring to open the read methods, node-linked
notifications and presence events. To expose full public IPv4 and IPv6 to
`common:getNodes` and `admin:listClients`, enable public addresses separately.
Private sites require both permissions for full public addresses. Expanding
access requires scoped 2FA. Revocation is immediate for subsequent reads, and
replacing a package drops both grants. Hidden nodes and nonpublic addresses
remain filtered.

To extend the table, define the input schema, capability check, data scope and
result projection together. Keep the actual Core RPC allowlist separate. Add
tests using different unmodified packages and versions, plus rejected input,
private site data and a mismatched grant. Core writes, SQL, authentication
changes, Agent transport frames and arbitrary commands have no V1 operation.

## Page transport

A declared admin iframe runs with an opaque origin. Its document response
adds the same transport bootstrap for every V1 admin page. Package HTML,
scripts and modules on disk remain byte-for-byte as uploaded. The bootstrap
forwards same-page fetch requests using a MessageChannel. The panel transport
enforces the administrator's session, origin, plugin ID, declared page,
runtime generation and expiry. Calls can only address the current runtime's
registered RPC methods and exact HTTP routes. Direct HTTP use of arbitrary
plugin routes on the shared panel origin stays disabled. The public listener
continues to enforce its own public-site boundaries.

The bridge handles bounded fetch calls. A verified plugin-owned HTTP route
receives a synthetic administrator role without user identifiers or credentials
and returns its result in a data envelope. The bridge forwards up to 80 KiB of
request bytes and the request's media type. Handlers can use `req.body` for
text or `req.bodyBytes` for the original bytes. The iframe loads packaged scripts and
styles and supports local form validation and dialog submission. The CSP blocks
network form submissions, third-party scripts and direct fetch. Legacy themes
use the iframe's own styles when the browser denies access to the parent document.

## Package admission and Agent jobs

Market and manual ZIPs pass the same admission policy before retention.
Activation, updates, reloads and restored runtimes recheck it. The package
denylist and denied entry fingerprints are only admission rules. A successful
match grants nothing. Host execution, listening sockets and unrestricted file
access are rejected independently of the package name. The first approval
under the expanded V1 system RPC capability requires fresh review for a package
previously approved with that permission. Open Plugin Approvals to review the
retained package and confirm with 2FA. Agent tasks are discovered during package
review from recognized V1 operation and command literals in the entry script
and statically referenced relative JavaScript modules. The scan is bounded.
Its result proposes tasks for human review. Dispatch remains bound to the
current approval, the registered task schema and the selected nodes.

A legacy typed task uses the same signed pipeline as the [V2 SDK](plugin-agent-jobs.md).
Each task requires a selected Agent, local per-package authorization through
the Rescue helper, a Linux root systemd service and a configured sandbox. A
submission during the 15-second reconnect window can wait for a fresh lease
stream. Dispatch verifies current node selection and the reconnecting Agent's
local task grant before signing the lease. Agents that advertise sequential
leases reuse the current stream after reporting completion. A stream refreshes
its grant snapshot after one minute at the next task boundary. Cancellation or
expiry closes the stream so the next lease waits for a fresh local snapshot.

The original Unlock Test submits group and address-family options. The panel
projects typed service results back into its expected layout. The installed
probe uses fixed concurrency and omits host IP and ISP metadata. Recovery
returns the current runtime's cached task ID, and cancellation stops that
runtime's matching lease. The panel keeps results for seven minutes from
submission. Restarting the panel or reloading the plugin starts a new scope.

The original IPQA Alert Report uses the same registry for date-filtered alerts,
the archive manifest and a batch of named exports. See the
[IPQA export layout](plugin-agent-jobs.md#ipqa-archive-export) for node setup.

## Panel Worker

The Linux panel starts one Bubblewrap Worker for each active package. The
Worker evaluates the original entry and modules, mounts the package read-only
and exposes persistent writable data through `__storageDir__`. The panel keeps
its database, credentials and lease signing key outside the Worker filesystem.
Use `__storageDir__` for plugin state that must survive a reload or update.

V1 and V2 share the same host module and permission checks. The panel
associates each IPC connection with the exact active instance. Configuration,
notification registration, RPC, and the Agent SDK use bounded control messages.
HTTP bodies and WebSocket frames travel on separate, bounded connections with
backpressure and cancellation. The panel opens validated outbound TCP sockets
and relays bytes over a Unix socket. The Worker negotiates TLS and SMTP
STARTTLS with the destination.

On unload or unexpected Worker exit, the panel closes the plugin's sockets,
removes its callbacks and clears its active runtime. Unexpected exit disables
the plugin and records an error visible in Plugin Management. See the
[administrator guide](../guides/integrations/plugins.md#worker-requirements)
for deployment and migration requirements.
