# Cockpit plugin and web UI

Oxidation offers two web surfaces, read-only by default. The
standalone server has an opt-in authenticated mutation path for
allowlisted service start/stop/restart and update checks
([web-ui-mutations.md](web-ui-mutations.md)); update apply and
rollback stay on the CLI (`oxctl update --apply`,
`oxctl rollback --apply`, root + bootc).

| Surface | Where | Backend |
|---|---|---|
| Cockpit plugin | `cockpit/oxidation/` | `cockpit.spawn(["oxctl", "status"/"doctor", "--json"])` |
| Standalone server (default admin UI, socket-activated loopback; Cockpit backup) | `crates/oxidation-web` | std-only Rust HTTP, host files, systemctl, journalctl, and bootc |

Brand for both is flat two-tone only (brand/BRAND.md): Rust `#C75124`
+ Verdigris `#2E8B7A` on Charcoal `#0E1514`, Bone `#F4E9DC` text, no
gradients, `prefers-color-scheme` light theme on Bone. Status is
never encoded by colour alone - doctor rows carry a PASS/WARN/FAIL
label as well.

## Cockpit plugin

Files: `manifest.json` (menu entry "Oxidation" → `index.html`),
`index.html`, `oxidation.css`, `oxidation.js`. The JS loads
`../base1/cockpit.js` and calls `cockpit.spawn` **without** superuser
escalation, so it runs as the logged-in Cockpit user - the same
privileges as `oxctl status` in a terminal. `oxctl` must be on that
user's `PATH` (in the image: `/usr/bin/oxctl`).

One wrinkle: `oxctl doctor --json` exits 1 when any check FAILs, and
`cockpit.spawn` rejects on non-zero exit while still delivering
stdout. The plugin parses stdout first and only reports an error when
there is no usable JSON, so a failing host still renders its checks.

Install for development (per-user, no packaging yet):

```sh
mkdir -p ~/.local/share/cockpit
cp -r cockpit/oxidation ~/.local/share/cockpit/
# then open https://<host>:9090 and pick "Oxidation" in the menu
```

For the image, the same directory belongs at
`/usr/share/cockpit/oxidation/` (packaging that is image work, not
done here). Opened outside Cockpit the page says so plainly instead
of failing silently, and points at the standalone server.

Not verified against a live Cockpit host yet - there is no booted
Oxidation image to verify against. The spawn contract follows the
documented `cockpit.spawn(argv, {err: "message"})` promise API; treat
first boot as the verification step.

## Standalone server: oxidation-web

The standalone dashboard shows Host, Health, Services, Logs, and Update.
Host details, health checks, service counts, and local update status render
with JavaScript disabled. JavaScript adds host refresh, a filterable service
table, unit details, journal controls, and an explicit update check.

### Read-only dashboard controls

- A unit search box filters the loaded service rows by unit name or
  description (case-insensitive, no extra fetch) on top of the state filter,
  and shows "N of M units".
- A failed-units banner lists failed units found in the currently loaded list
  (not fleet-wide state) with a button that switches the filter to `failed`.
- "Auto-refresh (30s)" is off by default. When enabled it refreshes host,
  health, and services every 30 seconds, pauses while the tab is hidden, and
  skips a refresh if one is still in flight. Logs and update checks are never
  auto-refreshed.
- The **Deployments** panel loads booted, staged, and rollback image references
  through `GET /api/deployments` when you click **Load deployments**. The probe
  has a three-second timeout and runs outside the auto-refresh cycle.

```sh
cargo run -p oxidation-web                 # 127.0.0.1:9091
cargo run -p oxidation-web -- --bind 127.0.0.1:8080
OXIDATION_WEB_ADDR=127.0.0.1:8080 oxidation-web
```

| Route | Response and parameters |
|---|---|
| `GET /` | Server-rendered dashboard. `/index.html` is an alias. |
| `GET /api/status` | Host JSON with `hostname`, `os`, `os_id`, `os_version`, `kernel`, `arch`, `uptime_secs`, and `uptime`. The overlapping fields match `oxctl status --json`. |
| `GET /api/services` | Up to 500 units, overall state counts, and a truncation flag. Optional `state=failed\|active\|inactive` filters the rows. The counts cover all units parsed within the subprocess output cap. `counts_partial` indicates when that cap was reached. |
| `GET /api/services/<unit>` | Fixed systemd properties for a single service, including state, PID, and fragment path. |
| `GET /api/logs` | Journal lines with a truncation flag, capped at 256 KiB of source text. `lines` defaults to 100 and integers are clamped to 1–500. Optional `unit` selects one service. Optional `priority` accepts 0–7 or `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`, or `debug`. |
| `GET /api/update` | bootc presence, OSTree boot marker, booted/staged/rollback images when reported, and bounded `bootc status` output. |
| `GET /api/deployments` | On-demand booted/staged/rollback image references (`bootc_booted` plus refs; `available: false` off image-mode hosts). |
| `GET /api/storage` | On-demand mounts from `/proc/mounts` (pseudo-filesystems filtered) with `df -hP` size/used/avail/use-percent when a row matches, else `null` usage fields. |
| `GET /api/net` | On-demand interfaces with operstate, MAC, MTU, speed, loopback flag, and rx/tx byte/packet counters when readable, else `null` fields. |
| `GET /api/update/check` | Explicit `bootc upgrade --check`. The check may contact a registry and stages nothing. It times out after 60 seconds. A process-wide cache shares successful and failed results for 60 seconds, with `checked_at_unix`, `cached`, and a nullable `update_available`. |
| `GET /api/health` | Failed-unit, available-memory, load-per-CPU, and bootc checks, with raw memory/load figures. The overall level is the worst known result. Memory warns below 15% and fails below 5%. Load warns above 1× CPU count and fails above 2×. |
| `GET /healthz` | HTTP liveness, returning `ok`. |

HEAD is supported. A HEAD request to the update-check route skips the
registry probe. Other methods return 405 JSON and `Allow: GET, HEAD`, except
`POST /api/login`, `POST /api/logout`, and the opt-in mutation POSTs
(`POST /api/services/<unit>/<action>` and `POST /api/update/check`). The
mutation POSTs return 403 while mutations are disabled. `GET /api/mutations`
is not a mutation: it reports the effective policy to authenticated clients,
including `"enabled":false` while mutations are disabled, rather than
returning 403. Unknown routes return 404. Invalid known parameters
return 400 and unknown query parameters are ignored. Unit names are
percent-decoded before validation. They must end in `.service`, contain
at most 128 characters from `[A-Za-z0-9@._:-]`, and may contain neither
`..` nor a leading dash or dot.

The std-only server handles up to 32 concurrent connections and returns
503 JSON at capacity. Request heads (line plus headers) are limited to
16 KiB and sockets use
5-second timeouts. Local commands use fixed arguments, capped output,
and a 3-second timeout. Missing, failing, or timed-out commands return
HTTP 200 with `available: false` and an error. Host information comes
from `/proc` and os-release, so the dashboard can identify the actual
host on a development machine or container.

### Security and systemd

The dashboard supports bearer-token authentication
(`--token-file`, `$OXIDATION_WEB_TOKEN_FILE`, `$OXIDATION_WEB_TOKEN`,
or the systemd credential `oxidation-web-token`); browsers sign in
through a login page that sets an HttpOnly, `SameSite=Strict`
session cookie (signed, server-enforced 24-hour expiry, never the
token itself), and `/healthz`
stays open. Without a token the server refuses non-loopback binds.
It does not terminate TLS: keep it on loopback and use SSH
forwarding (`ssh -L 9091:127.0.0.1:9091 <host>`) or a TLS reverse
proxy for remote access. Full design and proxy examples:
[web-ui-auth-tls.md](web-ui-auth-tls.md). Responses use a
restrictive CSP, `no-store`, `nosniff`, and
`Referrer-Policy: no-referrer`.

Journal entries can contain sensitive host and application data. Visibility
depends on the server process user and groups. The packaged service uses
`DynamicUser=yes`, allows local UNIX sockets for systemd probes, and
keeps IP networking restricted to localhost. Its sandbox and privileges
may prevent registry or bootc access: `IPAddressDeny=any` with
`IPAddressAllow=localhost` blocks the update check's registry
traffic until an operator deliberately relaxes it in a drop-in.
Journal group access is disabled
by default. An operator who has restricted dashboard access can opt in
with a service drop-in:

```ini
[Service]
SupplementaryGroups=systemd-journal
```

Mutations are disabled by default. An operator may explicitly enable
authenticated service start/stop/restart for an exact unit allowlist
plus an update-check trigger, with CSRF defence, dry-run previews,
exact confirmation, and audit logging; see
[web-ui-mutations.md](web-ui-mutations.md). Update apply/rollback and
everything else stay with the privileged `oxctl` CLI. The packaged
`DynamicUser=yes` unit cannot mutate until an operator grants a
dedicated user narrow polkit rights.

## Tests

```sh
cargo fmt -p oxidation-web
cargo clippy -p oxidation-web --all-targets -- -D warnings
cargo test -p oxidation-web
```

The suite exercises the parsers, validation, route dispatch with fake
probes, update-check caching, and escaped server-rendered output.

Smoke test by hand:

```sh
cargo run -p oxidation-web -- --bind 127.0.0.1:19091 &
curl -s http://127.0.0.1:19091/healthz
curl -s http://127.0.0.1:19091/api/status
curl -s http://127.0.0.1:19091/api/health
curl -s 'http://127.0.0.1:19091/api/services?state=failed'
curl -s 'http://127.0.0.1:19091/api/logs?lines=5'
curl -s http://127.0.0.1:19091/api/update
curl -s -X POST http://127.0.0.1:19091/api/update   # 405
curl -s http://127.0.0.1:19091/api/mutations        # enabled:false by default
curl -s http://127.0.0.1:19091/ | head
```
