# V1 plugin compatibility

The panel loads the original V1 ZIP, including its JavaScript, CommonJS
modules and page assets. Compatibility is implemented at the host API boundary.
The built-in V1 operation table in `internal/plugin/legacy_rpc.go` resolves
calls by method. A plugin needs an approved `allowSystemRPC` grant to reach it.
Use the same operation handler for every package that sends a compatible call.

| V1 API | Host behavior |
| --- | --- |
| `server.registerNotificationChannel` | Registers the original channel ID. Event node data is projected to ordinary notification fields. Plugin channels cannot receive login notifications. |
| `server.call` for metadata or public monitoring | Dispatches explicit read methods with a guest principal. Private sites keep monitoring data private. |
| `admin:listClients` | Reads a bounded projection of visible nodes on public sites. Fields include display, hardware and billing information. |
| `admin:sendNotification` | Accepts the legacy flat event and nested event envelope. Node inputs accept UUIDs only. The host validates visibility, reserves login and bounds event size and rate. |
| `admin:exec` and `admin:getTaskResultsByTaskId` | The recognized legacy CPU sampling request resolves to `cpuSteal.sample`. Results are scoped to the reviewed package and runtime generation. |
| Legacy Agent connection hooks | Observe aggregate visible node presence on public sites. The host supplies a synthetic connection ID. |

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

The bridge handles bounded fetch calls. It strips authentication context and
returns route results in a data envelope. Third-party scripts and unrestricted
browser connections are outside the iframe policy. Plugins requiring additional
browser authority need an upstream release that works within those constraints.
Legacy themes that read the parent document directly use the iframe's own
styles when the browser denies access.

## Package admission and Agent jobs

Market and manual ZIPs pass the same admission policy before retention.
Activation, updates, reloads and restored runtimes recheck it. The package
denylist and denied entry fingerprints are only admission rules. A successful
match grants nothing. Host execution, listening sockets and unrestricted file
access are rejected independently of the package name. The first approval
under the expanded V1 system RPC capability requires fresh review for a package
previously approved with that permission.

A legacy typed task uses the same signed pipeline as the [V2 SDK](plugin-agent-jobs.md).
Each task requires a selected Agent, local per-package authorization through
the Rescue helper, a Linux root systemd service and a configured sandbox.
Older unlock and IPQA scripts that require general Agent commands need an
upstream update to use the supported V2 task interface.

The panel still runs MoeJS in its own process. A separate low-privilege
panel Worker remains an outstanding isolation requirement.
