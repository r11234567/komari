# Serving installed public themes

## One hostname

Open **Settings → Theme**, enable **Allow third-party themes to share the
management origin**, and complete the verification. Existing CLI and
environment opt-ins apply until a panel administrator saves this setting.

Open **Settings → Theme** or **Theme Market**, choose an installed theme and
select **Set as Active Theme**. You can switch back to the built-in theme from
the same page. When the setting is unset, Komari serves the built-in theme on
the shared listener.

An activated theme runs on the same browser origin as the management panel.
Only activate themes you trust with access to that origin. Keep using separate
origins for untrusted themes. Site-wide custom HTML and public plugin HTTP hooks
are available through the dedicated public origin.

Direct plugin API requests from a public theme also use the dedicated public
origin. For example, the Availability History card in Emerald Insights calls
`/api/plugin/availability-history/v1/summary`. A 404 on a shared origin can
make the theme report a missing plugin even after installation and activation.
Check that the plugin is running in Plugin Management, then check the request
on the public hostname after configuring the two listeners below.

## Separate public and management hostnames

The dedicated public listener serves installed themes, custom head and body
HTML, and public plugin HTTP routes and hooks.

Configure both upstreams in the reverse proxy. For example:

| External origin | Komari listener | Environment |
| --- | --- | --- |
| `https://status.example.com` | `127.0.0.1:25774` | `KOMARI_LISTEN`, `KOMARI_PUBLIC_ORIGIN` |
| `https://panel.example.com` | `127.0.0.1:25775` | `KOMARI_PANEL_LISTEN`, `KOMARI_PANEL_ORIGIN` |

The proxy forwards the external hostname and HTTPS scheme using the configured
trusted proxy settings. Point Agents and management browsers to the panel
hostname. Keep the Cloudflare Agent gRPC setting when proxying Agent traffic
through the Cloudflare orange cloud.

The equivalent server arguments are `--listen`, `--public-origin`,
`--panel-listen`, and `--panel-origin`. Include `--trusted-proxies` if
the proxy is outside the panel's loopback interface.

When a hostname previously served third-party scripts, use a fresh hostname
for the panel. Browsers may still have a service worker or cache from the old
origin. Sign in on the new hostname and register a Passkey for the new RP ID
using a retained administrator sign-in method before retiring the old entry.

On the deployed hosts, verify that `/` on the public hostname renders the
selected theme, `/admin` returns 404 there, and the panel hostname serves
`/admin` while returning 404 for `/themes/` and public plugin URLs.
