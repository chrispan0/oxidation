# Telemetry (opt-in only, disabled by default)

Oxidation telemetry exists to answer a few aggregate questions - which
versions and architectures are in use, whether updates succeed, and roughly
what class of hardware people run - so releases can be prioritized. It is
**off by default.** The client (`/usr/bin/oxidation-telemetry`, built with
HTTPS) and a weekly timer (`oxidation-telemetry.timer`) ship in the image,
but the timer is a no-op that creates no state and sends nothing unless
the operator opted in. The installer asks during install (default no,
payload, endpoint, and turn-off explained; answer-file
`[telemetry] enabled=false`): yes is the opt-in and writes an enabled
config for `https://telemetry.oxidation.me` into the installed system;
no writes an explicit disabled config with no endpoint. Operators can
also opt in later, to that endpoint or their own receiver, with
`opt-in --endpoint`. There is no feedback form.

## Principles

1. **Disabled by default, forever.** No config file, or `enabled=false`,
   means disabled: the weekly timer exits 0, creates no state, and sends
   nothing (`send --apply --if-enabled`). The installer asks during
   install (default no) and explains what would be sent, where, and how
   to turn it off (the client's `opt-out --send-delete`).
2. **Endpoint only after opt-in.** Answering yes at install records
   `https://telemetry.oxidation.me` in `/etc/oxidation/telemetry.conf`;
   answering no records no endpoint. The manual `opt-in` command still
   requires an explicit `--endpoint`, so homelab and enterprise
   operators can point it at their own receiver instead.
3. **Allowlist, not blocklist.** The schema v2 payload has exactly ten fields (below); schema v1 payloads with exactly the six v1 fields are still accepted on ingest.
   Client and server both reject anything else - unknown fields are an
   error, never silently dropped or stored.
4. **Anonymous, rotating install id.** A random 128-bit id, generated from
   the OS RNG, not derived from hostname, MAC, machine-id, serial, or any
   account. It rotates every 30 days by default, which limits direct
   id linkage between periods but does not guarantee unlinkability:
   records can still correlate through receipt days and distinctive
   payload fields, especially in small populations. Deleting or
   rotating it removes the direct id link to past records, nothing
   more.
5. **Preview and dry-run first.** `preview` prints the exact JSON bytes;
   `send` is a dry-run unless `--apply` is given. Neither touches the
   network, and preview before opt-in creates no state file.
6. **Opt-out and delete are first-class.** `opt-out` disables and clears
   the id; `--send-delete` (or `delete --apply`) asks the server to erase
   records for the current id and for rotated-away ids still inside the
   retention window (kept only in the local 0600 state file, never sent
   as telemetry, pruned after 90 days). Deletion is never sent
   automatically.
   Opt-out always completes locally: a failed deletion request, an
   invalid config (reset to disabled, a `policy=disabled` line is kept),
   or a corrupt state file is reported but never blocks revoking consent.
7. **Enterprise lock-off.** Config `policy=disabled` refuses opt-in
   entirely, for managed fleets. Config management can also pre-seed an
   internal endpoint with `enabled=true` only where the organization's own
   consent policy allows it - that is the operator's explicit act, not a
   default.

## Payload schema (v2; v1 still accepted on ingest)

Exactly these fields, nothing else:

```json
{"schema":2,"install_id":"0123456789abcdef0123456789abcdef","os_version":"1.0.0","codename":"azure","arch":"x86_64","update_channel":"beta","update_success":true,"boot_success":true,"failure_reason":"none","hardware_class":"vm-medium"}
```

| Field | Values | Why |
|---|---|---|
| `schema` | `2` (clients emit v2; receiver also accepts exact v1) | Versioning |
| `install_id` | 32 lowercase hex, rotates ≤30 days | Count installs / dedupe; rotation limits direct id linkage, not a guarantee of unlinkability |
| `os_version` | e.g. `1.0.0` (Oxidation release from os-release `VERSION`, never the EL platform `VERSION_ID=10`) | Version adoption, EOL planning |
| `arch` | `x86_64`, `aarch64`, `arm`, `riscv64`, `ppc64le`, `s390x` | Build/target priorities |
| `update_success` | `true`, `false`, `"unknown"` | Catch broken updates early |
| `hardware_class` | `unknown`, `vm-small/medium/large`, `bare-small/medium/large`, `sbc`, `laptop`, `server` | Coarse sizing; exact CPU/RAM would fingerprint a host |
| `codename` | bounded label, e.g. `azure` (lowercase, <=32 chars) | Release codename adoption |
| `update_channel` | `beta`, `stable`, `lts`, `rolling` | Channel health |
| `boot_success` | `true`, `false`, `"unknown"` | Catch boot regressions |
| `failure_reason` | `none`, `bootloader`, `kernel-panic`, `init-failed`, `disk-full`, `network`, `update-rollback`, `secure-boot`, `installer`, `driver`, `unknown` | Coarse diagnosis; enum only, never free text/logs |

Never sent: hostname, IP address, username, machine-id, MAC/serial,
installed packages, file paths, command history, timestamps (the server
records only the receipt *day*, for retention), or free-form strings.
Payloads are capped at 1024 bytes; the server parser accepts only a flat
object with string/bool/int values - no nesting, arrays, escapes, or
duplicate keys.

## Client

```sh
oxidation-telemetry status                 # disabled unless opted in
oxidation-telemetry status --json          # machine-readable status
oxidation-telemetry preview                # exact JSON, sends nothing
oxidation-telemetry opt-in --endpoint https://telemetry.example.org
oxidation-telemetry send                   # dry-run (default)
oxidation-telemetry send --apply           # actually send
oxidation-telemetry rotate                 # new install id now
oxidation-telemetry delete --apply         # erase server records, rotate id
oxidation-telemetry opt-out --send-delete  # disable + erase + clear id
```

Config (`/etc/oxidation/telemetry.conf`, strict `key=value`, unknown and
duplicate keys fail closed) and state (`/var/lib/oxidation/telemetry.state`, mode 0600,
local-only rotation day) paths are overridable with `--config`/`--state`.

`status --json` prints one JSON object. The booleans `enabled` and
`endpoint_configured` report whether telemetry is enabled and whether an
endpoint is configured. `config_path` and `state_path` report the paths in use,
and `schema` is the telemetry payload schema version. JSON status omits the
configured endpoint URL and install ID. Both status modes send nothing and
create no state.

Example config after opt-in:

```ini
enabled=true
endpoint=https://telemetry.example.org
policy=opt-in
rotation_days=30
tls_pins=
```

Managed lock-off is just `policy=disabled`.

### Transport honesty

Build the client with HTTPS support using the non-default `rustls` feature.

```sh
cargo build --locked -p oxidation-telemetry --features rustls
```

Sending telemetry requires opting in (installer yes, or `opt-in
--endpoint`) - then the shipped weekly timer runs
`send --apply --if-enabled --boot-success true`, or run `send --apply`
manually. The image builds the client with the `rustls` feature; a
default-features build reports a not-wired error for HTTPS sends. Plain
HTTP is available on loopback for testing the example receiver.

HTTPS uses native system trust roots (including the usual
SSL_CERT_FILE/SSL_CERT_DIR overrides the platform loader honors, so
run it with a trusted environment). An enterprise CA works when the
system trusts it and the receiver certificate matches the endpoint name.
Certificate revocation (CRL/OCSP) is not checked. SPKI pins do not
protect against a compromised pinned key - a compromised key still
matches its own pin. If a pinned receiver key is compromised, replace
the key and remove its pin from clients (ship the replacement pin
first, per the backup-pin note below); pinning only narrows which keys
are accepted, it revokes nothing.
The client requires TLS 1.2 or 1.3 and offers `http/1.1` via ALPN.
Optional `tls_pins=<hex>,<hex>` entries are SHA-256 hashes of the leaf
certificate's SPKI, checked after chain and hostname verification. An empty
pin list uses chain and hostname verification alone. The CLI refuses to
send with a single pin and accepts up to four distinct pins. Keep a backup
pin for key rotation. Text status shows the configured pin count.

The client sends one POST and treats every non-2xx status as an error.
It follows no redirects and retries no requests. It uses a five-second
connect timeout per resolved address (at most four addresses), five-second
socket read and write timeouts, and a 20-second overall exchange bound. The request body cap is 1024 bytes and the response read cap is
4096 bytes. DNS resolution uses the system resolver, which has no
client-side timeout.

## Server ingest spec

Example receiver: `oxidation-telemetry-receiver` (std-only, same crate).
It handles connections concurrently (bounded at 32 threads, excess gets
`429`) so one stalled client cannot time out queued POSTs; the store
lock is held only for the update plus its persist, never across socket
reads. The production endpoint `https://telemetry.oxidation.me` runs it
behind a TLS-terminating proxy; the aggregate dashboard is private,
Tailscale-only (`100.70.0.1:8798`), and shows crash/boot aggregates
with no install ids or IPs.

- `POST /v1/telemetry` - strict allowlist validation as above.
  `202` accepted, `400` invalid (including any non-allowlisted field),
  `413` over 1024 bytes, `429` rate-limited, `500` if the store file could
  not be written (never reported as accepted/deleted). Sends are
  idempotent per install id per receipt day: an exact retransmission
  returns `202 {"accepted":true,"duplicate":true}` without a second
  record or rate-limit charge, and a changed payload the same day
  replaces that day's record (latest outcome wins), so aggregates
  count installs, not sends. The dashboard deduplicates the same way
  and maps legacy `os_version` `10`/`10.0` records to `1.0.0 (Azure)`.
- `POST /v1/delete` - `{"schema":2,"action":"delete","install_id":"…"}` (schema 1 also accepted);
  possession of the anonymous id is the credential. Returns count deleted.
- `GET /healthz` - `200`.
- **No IP logging or storage.** The receiver never reads, logs, or stores
  the peer address, and stores only receipt day + payload. A production
  deployment must keep that property end-to-end: TLS-terminating proxy
  access logs, load balancer logs, and error traces must not record source
  IPs or raw payloads, or the anonymity design is void.
- **Rate limiting without IPs:** per-install-id cap (default 4/day,
  exact duplicates exempt as above) plus a
  global cap (default 100k/day). Tradeoff: an attacker can mint ids, so
  the global cap and aggregate-only analysis are the backstop; do not
  "fix" this by retaining IPs.
- **Retention:** raw records purge automatically after 90 days by default
  (`--retention-days`, at least 1; future-dated records are purged too).
  Backups of the store must expire on the same
  schedule. Publish only aggregates (e.g. counts by version/arch/day);
  small cells should be suppressed before publication.
- **Store format** (example): one line per record, `<receipt_day> <json>`.
  Corrupt store files make the receiver refuse to start rather than guess.

```sh
oxidation-telemetry-receiver --listen 127.0.0.1:8797 \
  --store /var/lib/oxidation-telemetry/records.log \
  --retention-days 90 --per-id-per-day 4
```

## Threat notes

- A network observer sees that a host contacted the endpoint (timing/size),
  even with TLS. Rotation limits long-term linkage; it does not hide the
  connection itself. Operators who care should self-host or stay opted out.
- The install id is a bearer credential for deletion. It lives in a 0600
  state file. Text status displays it when state is present.
- Aggregates can still leak in tiny populations (one `s390x` install).
  Suppress small cells; prefer weekly rollups over daily for publication.

## Verification

`cargo test -p oxidation-telemetry` proves, among other things: disabled
sends nothing (counting transport), dry-run sends nothing, missing config
is disabled, preview creates no state, server rejects
hostname/ip/user/machine_id and other non-allowlisted fields, id rotation,
opt-out/delete, rate limits, and retention purge.

## Schema v2 (2026-12-23, beta codename Azure)

Chris approved adding optional crash/boot-failure reporting, still
opt-in only and off by default. Schema v2 keeps every v1 rule
(allowlist, rotating anonymous id, no IP/hostname/username/free text,
receipt day only, 90-day retention) and adds exactly four fields:

| Field | Values | Why |
|---|---|---|
| `codename` | e.g. `azure` | Release codename adoption |
| `update_channel` | `beta`, `stable`, `lts`, `rolling` | Channel health |
| `boot_success` | `true`, `false`, `"unknown"` | Catch boot regressions |
| `failure_reason` | `none`, `bootloader`, `kernel-panic`, `init-failed`, `disk-full`, `network`, `update-rollback`, `secure-boot`, `installer`, `driver`, `unknown` | Coarse crash/boot diagnosis; enum only, never free text, logs, or stack traces |

Implemented in the client and receiver: clients emit v2 (defaults
`codename=azure`, `update_channel=beta`, `boot_success="unknown"`,
`failure_reason=none`; override with `--codename`, `--update-channel`,
`--boot-success`, `--failure-reason` on `preview`/`send`), and the
receiver accepts exact v1 or exact v2 payloads and rejects everything
else. The private dashboard (`deploy/telemetry-dashboard/dashboard.py`,
Tailscale-only, never public) aggregates
installs by day, version, codename, architecture, channel, and
hardware class, plus boot/update success rates and failure-reason
counts. It never displays install ids or IP addresses and keeps no
access log. Public reporting, if any, is aggregates only with small
cells suppressed.
