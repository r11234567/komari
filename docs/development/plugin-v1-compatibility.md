# V1 plugin compatibility

V1 ZIPs retain the legacy manifest and runtime APIs. A notification plugin can
register its channel with `server.registerNotificationChannel` from its
existing entry point. The shared V1 RPC bridge requires an approved
`allowSystemRPC` capability and dispatches its read operations with the guest
principal. The method list lives in `internal/plugin/legacy_rpc.go`. Monitoring
reads use the public guest projection and are available only on public sites.
Private sites expose the metadata used at sign-in.

## Host adapters

Register an adapter from `registerLegacyAdapters` in
`internal/plugin/legacy_adapters_builtin.go` when a legacy release needs
different request or response shapes, an entry or module translation, or a
scoped native binding. Declare only the operations required by that release.
The registry matches the plugin short ID, approved ZIP digest, installed
receipt and original entry digest. Multiple audited releases of one plugin
can coexist. Use `requireReviewed` when a plugin must fail to load without a
matching reviewed adapter.

Use `legacyPagePolicy` to bind a verified legacy page to the exact RPC
methods or HTTP verbs and paths it needs. The page runs in an isolated iframe.
The parent bridge checks the interactive administrator, origin and runtime
generation. Static assets registered by an adapter have their own expected
hashes.

Use the [Agent task API](plugin-agent-jobs.md) for supported Agent operations.
A V1 adapter maps an old operation onto a typed task. V2 SDK callers use the
same task pipeline. Each task requires a selected node, local authorization on
that root systemd Agent and sandbox execution over the dedicated signed stream.
New plugins can use the [V2 development and usage guide](../guides/plugin-agent-tasks.md).

The market ZIP fixtures verify the audited releases. The browser suite
exercises the original administration pages inside their sandboxed iframe.
