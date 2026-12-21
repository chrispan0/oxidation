# Cockpit plugin and web UI

Two read-only web surfaces, one set of probes. Neither mutates the
host: updates and rollbacks stay on the CLI (`oxctl update --apply`,
`oxctl rollback --apply`, root + bootc) until a privileged web path
is designed and reviewed.

| Surface | Where | Backend |
|---|---|---|
| Cockpit plugin | `cockpit/oxidation/` | `cockpit.spawn(["oxctl", "status"/"doctor", "--json"])` |
| Standalone server | `crates/oxidation-web` | std-only Rust HTTP, `/proc` + os-release directly |

Brand for both is flat two-tone only (brand/BRAND.md): Rust `#C75124`
+ Verdigris `#2E8B7A` on Charcoal `#0E1514`, Bone `#F4E9DC` text, no
gradients, `prefers-color-scheme` light theme on Bone. Status is
never encoded by colour alone — doctor rows carry a PASS/WARN/FAIL
label as well.

## Cockpit plugin

Files: `manifest.json` (menu entry "Oxidation" → `index.html`),
`index.html`, `oxidation.css`, `oxidation.js`. The JS loads
`../base1/cockpit.js` and calls `cockpit.spawn` **without** superuser
escalation, so it runs as the logged-in Cockpit user — the same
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

Not verified against a live Cockpit host yet — there is no booted
Oxidation image to verify against. The spawn contract follows the
documented `cockpit.spawn(argv, {err: "message"})` promise API; treat
first boot as the verification step.

## Standalone server: oxidation-web

For hosts without Cockpit (dev laptop, container, rescue shell).
Std-only Rust, no dependencies, thread per connection, request line
capped at 8 KiB with 5 s socket timeouts.

```sh
cargo run -p oxidation-web                 # 127.0.0.1:9091
cargo run -p oxidation-web -- --bind 127.0.0.1:8080
OXIDATION_WEB_ADDR=127.0.0.1:8080 oxidation-web
```

9091 by default because 9090 is Cockpit. Routes:

| Route | Response |
|---|---|
| `GET /` | Server-rendered two-tone status page; JS refresh button re-fetches `/api/status` (page works with JS off) |
| `GET /api/status` | JSON: `hostname`, `os`, `os_id`, `os_version`, `kernel`, `arch`, `uptime_secs`, `uptime` |
| `GET /healthz` | `ok` |
| anything else | 404 JSON; non-GET/HEAD is 405 |

Field names match `oxctl status --json` where they overlap, so
tooling can consume either. Probes are the same read-only sources
oxctl uses (`/proc/sys/kernel/hostname`, `/proc/uptime`,
`/etc/os-release` falling back to `/usr/lib/os-release`); on a
non-Oxidation host they report that host honestly rather than faking
an Oxidation identity.

**Security:** the server has no authentication and no TLS. It binds
loopback by default — keep it there, forward it over SSH
(`ssh -L 9091:127.0.0.1:9091 <host>`), or put it behind Cockpit / a
reverse proxy that authenticates. Responses carry `no-store`,
`nosniff`, and a restrictive CSP; host-supplied strings are escaped
in HTML and JSON and inserted via `textContent` in JS.

## Tests

```sh
cargo test -p oxidation-web
```

Covers os-release parsing (quoting, junk lines), uptime
parse/format, JSON escaping and shape, the two-tone/no-gradient
render with hostname escaping, and pure routing (200/404/405,
query strings). Smoke test by hand:

```sh
cargo run -p oxidation-web -- --bind 127.0.0.1:19091 &
curl -s http://127.0.0.1:19091/api/status
curl -s http://127.0.0.1:19091/healthz
curl -s http://127.0.0.1:19091/ | head
```
