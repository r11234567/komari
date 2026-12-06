# Plugin permission grants and package admission

Implemented 2026-11-03. This replaces the earlier content-approval proposal and
preserves official plugin runtime interfaces.

Direct uploads, chunked uploads and catalog installs stage first installs and
permission expansions without executing code. Ordinary updates of an already
approved plugin reuse its live grant when special permissions are unchanged or
reduced; a disabled plugin stays disabled after an update. Pending packages do
not replace the approved active installation. Catalog identity,
version and checksum are validated before retention; the backend independently
hashes the retained ZIP bytes with SHA-256.

The review shows source, version, package fingerprint, prior version, all
capabilities/runtime-limit differences, and the approving/updating user/time.
Initial approval, added special capabilities and reauthorization after revocation
require fresh scoped 2FA. Package byte or version changes alone do not require
reapproval. A zero-capability first installation still requires initial approval.
Runtime compatibility settings and limits are not special permission grants.

## Mandatory authorization

`PluginService/DecidePluginPackage` supports activation (including explicit
rollback), revocation and discard. Every decision requires a live human admin.
New or expanded grants require a fresh, single-use authorization from the existing trusted credential
ceremony: TOTP, native notification OTP, or the trusted Passkey adapter.
The resource is `ScopedResource("plugin-package:" + action, short, packageDigest,
version, fullPermissionsHash, expectedCurrentDigest)`. Proofs expire and bind
user/session/security state. The server rebuilds the authoritative activation
target from the actual archive before consuming a proof.

There is no raw-code, empty-proof or unconfigured-2FA path for new grants. A
proof-free activation must be covered by the installed plugin identity’s live,
non-revoked package/permission grant, checked after rebuilding the actual
archive under the serialized transaction lock. Historical grants and grants for
other identities cannot authorize an update. Explicitly supplied proofs are
still consumed for activation and must be valid even if the current grant could cover it. Legacy
`approved=true` / `permissions_approved=true` cannot grant execution. Tokens,
Agents and role-only plugin identities cannot approve or manage plugins.
An interactive administrator can turn a plugin off without another 2FA prompt.
Turning it back on requires scoped 2FA and reuses the current package grant.
Caller-controlled approval flags cannot grant missing permissions.
Revocation clears the grant, so enabling afterward requires approval again.
Revocation and inactive-package discard reduce authority: an interactive human
administrator can perform them without 2FA, including when no second factor is
configured. They retain revision checks and auditing; optional old proof fields
do not block them. API-token revocation follows the same rule, retaining owner/session checks and the existing Origin protection.

## Transactions and compatibility

Validation/extraction finishes before stopping the old runtime. A serialized
transition checks the expected current revision as well as the candidate.
Startup failure restores the old approved code/runtime. A durable journal
restores interrupted transitions before startup loads plugins. State writes
are atomic; Unix directory synchronization persists journal/state renames.
The reserved `.komari-package.json` installed receipt must match the persisted
approved digest on enable, restart and reload paths.

Rollback uses retained exact archive bytes and follows the same live permission
grant check; a revoked package or expanded capabilities need fresh 2FA. Revocation clears
the persisted grant and unloads the runtime, hooks, injected fragments, RPC and
scheduled runtime jobs. Missing/damaged retained ZIPs do not prevent revocation.
Discard removes inactive packages; uninstall removes retained artifacts too.
Authorization attempts/completed decisions record actor, action, digest and
previous revision. A consumed proof cannot be reused after failed activation.

Official HTML injection, HTTP hooks, routes/WebSockets, notification channels
and normal runtime APIs remain. Plugin-owned foreign Bearer authentication
stays separate from Komari token restrictions. A plugin cannot use system RPC
to administer its own/another plugin's lifecycle; these management mutations
require a human identity. Existing configuration access keeps its original
capability checks and does not become an unrelated package approval prompt.

Saved configuration and `__storageDir__` survive updates. The Worker mounts
plugin code read-only. Plugins that previously wrote beside their script need
to write to `__storageDir__`. Approved scripts injected into public pages
still run in the public site's browser origin.

## Worker requirements

Server-side plugins require Linux with user and network namespaces and a
root-owned, non-setuid Bubblewrap at `/usr/bin/bwrap`. The panel account must
be able to start that sandbox and bind the plugin's package and storage
directories. Both V1 and V2 use the Worker. Where the sandbox cannot start,
including non-Linux systems, plugin startup fails and Plugin Management
shows the error. The rest of the panel can still start.

Each Worker uses a Linux data segment limit of at most 512 MiB for its
writable data mappings, a Go memory target of 192 MiB, and a Go thread
limit of 32. The Worker exits when its measured Go memory exceeds
320 MiB. The data segment limit does not bound total RSS or disk use.

Containers need a sandbox configuration that permits the nested namespaces
and mounts. Docker's default seccomp profile blocks the namespace creation
required by Bubblewrap. On Linux Docker Engine with AppArmor, use the
[Compose example and sandbox profiles](../../../deploy/plugin-sandbox/README.md).
The example runs the panel as a non-root user with all Docker capabilities
dropped. For managed containers, use a host-approved profile or run plugins
on a native Linux panel.
Open Plugin Management for the sandbox status, or run
`/app/komari plugin-sandbox-check` as the panel user in the container.
To allow a plugin to reach a private service, open **Private network** on
that plugin and approve the exact TCP host and port. Use a fixed destination IP
for services with stable addresses, including shared IPv4 addresses on Tailscale.
For a container whose address changes, enter its DNS name and the CIDR of its
private network. Every connection is checked against the approved destination.
Grants apply to the installed package digest. After a package update, select
the previous destinations you still trust and approve them together.
Deployments that set `KOMARI_PLUGIN_ALLOW_PRIVATE_NET` must migrate the
required destinations to individual plugin grants.

## V1 packages

Upload the upstream ZIP or select it in the market. Review the package and its
requested permissions before enabling it. Updates that change permissions or
the content of a package with selected Agent targets need fresh approval.
Previously approved packages with system RPC also need review when moving to
the new V1 operation table.

Notification channels use the existing channel IDs. Approved system RPC calls
can read ordinary site metadata and visible monitoring and node data. Private
site data and public node addresses each require their own package approval.
The panel mediates ordinary notifications and translates recognized CPU,
unlock and IPQA requests. See the [V1 development guide](../../development/plugin-v1-compatibility.md)
for the current operation list.

Open declared admin pages from the plugin menu. The isolated iframe can use the
RPC methods and HTTP routes registered by its own plugin, including named
path parameters and terminal wildcards. Refresh that
page after a reload, update or bridge-session expiry. Older pages that depend
on external scripts or core admin calls may require an upstream update.

Packages that require control of authentication, the panel path, host execution
or unrestricted file access are blocked. The old Cloudflare DDNS package
requires a Global API Key and is blocked. The Komari 1.5.0 theme patch is
classified as inapplicable. The original Unlock Test and IPQA Alert Report
packages use the same typed jobs as V2. Follow the
[Agent task setup](../plugin-agent-tasks.md) to select nodes and complete
independent authorization and sandbox setup on each selected node.

## Migration and limits

Permission-only historical approvals do not silently become package approvals.
Old installations remain stopped until their existing-directory snapshot is
reviewed and approved with 2FA; the snapshot is labeled as an existing
installation, not attributed to a newly verified download source.

Before deployment, configure an independent native TOTP or verified native OTP
contact on the old release. An account relying solely on an unapproved Passkey
plugin cannot use that stopped plugin to bootstrap its own approval. Prepare
the independent factor instead of adding a 2FA bypass. No production settings
or credentials are changed by this implementation.

Retention is limited to 100 MiB per ZIP, 64 packages / 512 MiB total retained ZIP
storage. Existing extraction limits remain: 10,000 files, 128 MiB per file,
512 MiB extracted. Traversal, duplicate paths, symlinks and reserved receipts
are rejected. Limit errors preserve the active version; discard unused packages
explicitly.

## Verification

[Focused Linux validation](https://github.com/r11234567/komari/actions/runs/41581713320)
passed race-enabled plugin/gateway/archive suites and real native-TOTP package
and policy tests. Coverage includes missing/unconfigured 2FA, altered targets,
wrong action/session, replay, first-install/expanded-grant denial, ordinary
update and switch reuse, disabled-state preservation, startup rollback,
interrupted recovery, state-write failure, missing-ZIP revocation, and staging
without execution. Final PR-head checks and embedded UI provenance are recorded
in the PR; these are separate from production validation.

The Web UI keeps approval/history in a compact on-demand dialog with one title
and description. Source, hash, actor and permission details are collapsed, and
statuses/source descriptions/permission labels follow the current locale.
Reductions use an ordinary confirmation without a verification ceremony.
Installs needing a grant open their review dialog;
ordinary updates complete without a permission prompt. API Tokens use a compact
multi-select node dropdown and describe only the available read scopes.
