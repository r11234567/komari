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
Switching an already approved plugin off/on reuses its current grant without
2FA; caller-controlled approval flags cannot grant missing permissions.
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

Saved configuration and `__storageDir__` survive updates. Runtime writes in the
plugin directory remain allowed and do not trigger continuous reapproval. As
before, updates replace the code directory; persistent data belongs in
`__storageDir__`. Admission is not continuous filesystem-integrity enforcement.
Approved same-origin scripts remain trusted code. This is not a sandbox for an
approved malicious plugin or protection from a fully compromised panel process.

## Reviewed V1 packages

V1 plugins can use shared runtime APIs such as notification channel
registration without a release adapter. With an approved system RPC
capability, `server.call` can also read site metadata and the guest monitoring
projection on public sites. Private sites keep the shared bridge limited to
login-page metadata. Package-specific legacy behavior uses the host adapter
interface described in the [V1 development guide](../../development/plugin-v1-compatibility.md).

The compatibility catalog is pinned to `komari-monitor/plugin-market` commit
`987d3f48754461a6583d637fda2842c17fee18b0`. The original archives are verified by
SHA-256. Some older package entry points are adapted by digest so they can use
the panel's current data and permission APIs.

| Catalog disposition | Packages |
| --- | --- |
| Notification delivery | Bark Plus, Email, Gotify, ServerChan³, ServerChan Turbo, Telegram |
| Reviewed panel features | API, Availability History, CF DDNS, Cloudflare DDNS, Domain Watch, Daily & Weekly Reports, Traffic Pool, Load Notification, MJPEG, NetForecast, Override Location, Scheduled Traffic Reports |
| [Tasks on individually authorized Agents](../plugin-agent-tasks.md) | CPU Steal Monitor, IPQA Alert Report, Unlock Test |
| Blocked | `admin-path`, `cloudflare-tunnel`, `github-proxy`, `komari-gfw`, `komari-otp-login`, `komari-passkey`, `onebox-bridge`, `tailscale-status` |
| Historical patch for 1.5.0 | `fix-1-5-0-theme-404` |

The panel executes approved package code through its MoeJS runtime. Reviewed
administration pages use an isolated iframe with a per-package bridge. The
Linux Agent task sandbox is a separate process boundary.

Open a compatible administration page from its entry in the panel. The
isolated iframe uses the current interactive session and can call only the
operations approved for that package version. Reload the page after updating
or reloading the plugin. Domain Watch provides its test notification button in
the Whois Lookup page.

Traffic Pool offers **节点计费流量** for the sum of the selected nodes' current
billable usage. Set a positive monthly quota and a counting rule on each node
that should contribute. Raw upload, download and combined modes retain the
pool's own accumulation and manual adjustment settings. For billed usage,
adjust each node's accounting through the panel's traffic calibration.

For Cloudflare DDNS 1.0.1, enter a Cloudflare Zone ID and an API Token limited to
that zone with permission to read the zone and edit DNS. Save the rules in the
plugin page and select the nodes that supply the addresses. The plugin encrypts
these settings in `__storageDir__/scoped-config.sealed` with the panel's
configuration key. Enter a new token and recreate rules when migrating from the
old account-email and Global API Key settings.

**Scheduled Traffic Reports** sends daily, weekly and monthly raw upload and
download totals. It uses the existing traffic report notification routes and
keeps the saved schedules and templates. A saved node selection follows the
current visible inventory.

**Daily & Weekly Reports** opens from the plugin administration menu. Save the
report configuration, then use that page to preview a historical period, send a
report, or download the report data. Dates use the configured IANA timezone.
To include a hidden node in an internal report, enable `includeHidden` and enter
its ID in `nodeIds`. For optional event forwarding, send the plugin Bearer token
to `POST /api/plugins/komari-daily-weekly-reports/events` on the panel origin.

**NetForecast** reads the core daily traffic ledger and displays the verified
billing amount when a node has a positive quota and an explicit counting rule.
The management page provides a read-only JSON view of the same visible nodes.
Change quota and reset policy in the node settings. The chart groups daily
history by UTC+8 and uses the current node policy for the next reset instant.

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
