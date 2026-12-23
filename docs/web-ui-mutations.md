# Web UI mutations (opt-in, authenticated)

Status: implemented in `oxidation-web` (wave 10), **disabled by
default**. The dashboard stays read-only until an operator
explicitly enables mutations with a token and an exact unit
allowlist. Nothing here makes the dashboard safe to expose directly
to a network: keep the loopback bind plus TLS reverse proxy (or SSH
tunnel) from [web-ui-auth-tls.md](web-ui-auth-tls.md).

## What can mutate

Only two shapes, both `POST`, both token-authenticated:

| Route | Effect |
|---|---|
| `POST /api/services/<unit>/start\|stop\|restart` | `systemctl --no-ask-password --no-pager <action> <unit>` for an allowlisted unit |
| `POST /api/update/check` | fresh `bootc upgrade --check` (stages nothing); separate `--allow-update-check` opt-in |

There is no generic command route, no shell, no enable/disable/mask,
no update apply/rollback, and no reboot. Those stay with the
privileged CLI. `GET /api/mutations` reports the effective policy
(enabled, dry-run-only, allowlist) to authenticated clients; the UI
shows action buttons only for allowlisted units when enabled.

## Fail-closed rules

Every layer must pass; any failure refuses and audit-logs the denial:

1. **Disabled by default.** Enabling requires `--enable-mutations`
   (or `OXIDATION_WEB_ENABLE_MUTATIONS=1`). Mutation scope options
   without the enable flag are a startup error, not a silent no-op.
2. **Token required.** Enabling without a configured auth token is a
   startup error, and dispatch re-checks it. There is no
   unauthenticated mutation path, including on loopback.
3. **Exact allowlist.** `--mutation-allowlist FILE` (one `.service`
   unit per line, `#` comments) and/or repeatable `--allow-unit`.
   Matching is exact string equality, capped at 64 units. Template
   instances (`foo@bar.service`), escaped names, `systemd-*`,
   `dbus*`, `polkit.service`, and `oxidation-web.service` itself can
   never be allowlisted. Before executing, the server verifies the
   unit's canonical systemd `Id` is exactly the allowlisted name, so
   an alias cannot smuggle a different unit through.
   Allowlisting a unit also authorises its dependency effects
   (starting/stopping it may pull in `Requires=`/`Wants=` units);
   choose units whose dependency graph you accept.
4. **CSRF defence.** Requests must carry `X-Oxidation-CSRF: 1` (a
   header a cross-site form cannot set), `Sec-Fetch-Site` must be
   `same-origin` when present, and `Origin`, when present, must be
   exactly `http(s)://<Host>`. Cookie-authenticated requests must
   present `Origin`; explicit bearer <redacted> may omit it. This is on
   top of the `SameSite=Strict` login cookie.
5. **Dry run by default.** An empty body, `{}`, or
   `{"dry_run":true}` is a preview: it returns the exact argv that
   would run and executes nothing. Execution requires
   `{"dry_run":false,"confirm":"restart example.service"}` where the
   phrase is derived from the validated route (`update check` for
   the update route). Unknown/duplicate JSON keys, wrong types, and
   trailing data are rejected. `--mutations-dry-run-only` locks the
   server to previews while staging an allowlist.
6. **Strict framing.** Bodies are capped at 4 KiB, read at exactly
   the declared `Content-Length`; duplicate lengths,
   `Transfer-Encoding`, and `Expect` are rejected, and `POST`
   requires an explicit length.
7. **Audit before execute.** Every preview, denial, intent, and
   outcome is a JSON line to stderr/journal and, with
   `--audit-log PATH`, appended to that file (created `0600`,
   symlinks and group/world-readable files refused). Records carry
   timestamp, sequence, action, unit, dry-run flag, and outcome —
   never the token or headers. If the intent record cannot be
   written, nothing executes. If an outcome record cannot be
   written, mutations are suspended until restart.
8. **Bounded execution.** One mutation at a time (excess gets 409,
   never queued), at least 2 seconds between executes (429),
   subprocess timeouts (30 s service, 60 s update check) with capped
   output, trusted absolute `systemctl`/`bootc` paths, fixed argv,
   cleared environment. A timeout reports outcome `unknown`: the
   systemd job may still complete after the CLI is killed.

## Enabling it

Stage in dry-run-only mode first, verify previews, then drop the
flag:

```sh
install -m 600 /dev/null /etc/oxidation/web-mutations.allow
printf '%s\n' example.service >> /etc/oxidation/web-mutations.allow
oxidation-web --bind 127.0.0.1:9091 \
  --token-file /etc/oxidation/web-token \
  --enable-mutations --mutations-dry-run-only \
  --mutation-allowlist /etc/oxidation/web-mutations.allow \
  --audit-log /var/lib/oxidation-web/audit.log
```

The allowlist above is created root-owned with mode `0600`, so only a
server running as root could read it — and the dashboard must not run
as root (see "Privilege" below). Give the file to the identity the
server actually runs as. For the dedicated `oxidation-web` user
recommended below, create it owned by that user and make sure
`/etc/oxidation` is traversable by it (for example mode `0711`, or
`0750` with a group the user belongs to):

```sh
install -o oxidation-web -g oxidation-web -m 600 /dev/null \
  /etc/oxidation/web-mutations.allow
```

For the packaged `DynamicUser=yes` unit there is no fixed user to own
the file, so hand it over as a systemd credential instead, the same
way the token is handed over in
[web-ui-auth-tls.md](web-ui-auth-tls.md#systemd): keep the source file
root-owned `0600`, add
`LoadCredential=web-mutations-allow:/etc/oxidation/web-mutations.allow`
to the unit drop-in, and point the flag at the private copy systemd
makes for the service user,
`--mutation-allowlist ${CREDENTIALS_DIRECTORY}/web-mutations-allow`.
The server does not look up that credential name itself; the path flag
is what selects it. Likewise, a dedicated or dynamic user cannot read
a root-owned `0600` `--token-file`, so give it the token via the
`oxidation-web-token` credential rather than loosening either file.

Equivalent environment: `OXIDATION_WEB_ENABLE_MUTATIONS=1`,
`OXIDATION_WEB_MUTATION_ALLOWLIST_FILE=...`,
`OXIDATION_WEB_ALLOW_UPDATE_CHECK=1`,
`OXIDATION_WEB_MUTATIONS_DRY_RUN_ONLY=1`,
`OXIDATION_WEB_AUDIT_LOG=...`. Invalid boolean values are startup
errors.

```sh
# Preview (executes nothing):
curl -H "Authorization: Bearer $TOKEN" -H 'X-Oxidation-CSRF: 1' \
  -H 'Content-Type: application/json' -d '{"dry_run":true}' \
  http://127.0.0.1:9091/api/services/example.service/restart
# Execute:
curl -H "Authorization: Bearer $TOKEN" -H 'X-Oxidation-CSRF: 1' \
  -H 'Content-Type: application/json' \
  -d '{"dry_run":false,"confirm":"restart example.service"}' \
  http://127.0.0.1:9091/api/services/example.service/restart
```

## Privilege: the packaged unit cannot mutate by default

The shipped `oxidation-web.service` uses `DynamicUser=yes` with no
capabilities, so `systemctl start/stop/restart` will normally be
denied by polkit and the mutation returns 502 — fail-closed, by
design. Do **not** fix that by running the dashboard as root.
Operators who want working mutations should run it as a dedicated
user and grant that user a narrow polkit rule for exactly the
allowlisted units and verbs, e.g. `/etc/polkit-1/rules.d/50-oxidation-web.rules`:

```js
polkit.addRule(function(action, subject) {
  if (subject.user === "oxidation-web" &&
      action.id === "org.freedesktop.systemd1.manage-units") {
    var unit = action.lookup("unit");
    var verb = action.lookup("verb");
    if (unit === "example.service" &&
        ["start", "stop", "restart"].indexOf(verb) >= 0) {
      return polkit.Result.YES;
    }
  }
});
```

Keep the polkit rule and the web allowlist in sync; either one alone
denying is enough to stop a mutation, which is the point. The unit
file carries a commented drop-in example (allowlist file, audit log
under `StateDirectory=`, dry-run-only first). Note the packaged
sandbox also blocks registry traffic (`IPAddressAllow=localhost`),
so POST update-check needs a deliberate drop-in relaxation too.

`GET /api/update/check` remains the wave-9 cached registry check
(authenticated, stages nothing); the POST route is the explicit
fresh trigger under the mutation policy.

## Disabling / rollback

Remove `--enable-mutations` (or the env var) and restart: mutation
routes return 403, buttons disappear, read-only behaviour is
unchanged. Rotating the token immediately invalidates cookies.
The audit log is append-only from the server's side; rotate it with
your usual log tooling (the replacement must be a regular `0600`
file, not a symlink).

## Verification

`cargo test -p oxidation-web` covers the policy core and dispatch
with a fake executor (disabled/unauthenticated/CSRF/origin/allowlist/
confirm/dry-run-only/audit/502 paths, framing rejection).
`scripts/web-mutations-smoke.sh` exercises the live binary in
dry-run-only mode: unauthenticated 401, missing-CSRF 403, preview
200 with `executed:false`, execute attempt 403, non-allowlisted
403, disabled-server 403, and an audit file with no token in it.
Real service execution is not smoke-tested on a dev laptop; verify
on a booted host with a throwaway allowlisted unit before trusting
it.
