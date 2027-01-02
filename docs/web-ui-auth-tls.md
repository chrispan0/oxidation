# Web UI authentication and TLS

Status: token auth implemented in `oxidation-web` (wave 8). In
Oxidation Pure the default service line is loopback **and**
authenticated: `oxidation-web --bind 127.0.0.1:9091 --token-file
/var/lib/oxidation/web-token`, where the token is generated on the
persistent var partition at first boot (0600, generate-once, an
invalid existing token fails firstboot closed rather than silently
rotating). Loopback alone is not the auth story — a forwarded or
proxied port must still meet the token and the HMAC session cookie
below. Read the token over SSH/console
(`cat /var/lib/oxidation/web-token` as the admin) to sign in.
In Pure the admin shell's SELinux domain (`admin_t`) may read
that file but not write it, and there is no service-restart
verb, so rotation is an explicit request to PID 1:
`oxctl web-token rotate` (as the admin, console or SSH) writes
a request file in `/run/oxidation/` — the same channel shape as
the shutdown request — and PID 1 generates the replacement
(0600, admin-owned, `web_token_t`), restarts the web service so
the old token and session cookies keyed by it stop working,
and reports the result back to oxctl. The shell never chooses
or prints the new value; read it with
`cat /var/lib/oxidation/web-token` as the admin, as above. On
the systemd appliance, rotate by replacing the token file and
restarting the service. TLS is
**not** terminated by `oxidation-web` itself and must not be
hand-rolled: the crate is std-only, and a from-scratch TLS stack is
exactly the kind of code that looks fine and fails open. TLS belongs
to a reverse proxy in front of the loopback server, or to a future
evaluated dependency (see "Future native TLS" below). Direct LAN
serving is an explicit alpha opt-in (Chris, 2026-12-25) with the
secure defaults below; it is never the shipped default and never
safe on an untrusted network.

## Token authentication

With a token configured, every route except `GET /healthz` requires
it. `/healthz` stays open for supervisors and reveals only `ok`.

Token sources, in precedence order:

1. `--token-file PATH`
2. `$OXIDATION_WEB_TOKEN_FILE`
3. `$OXIDATION_WEB_TOKEN` (works, but warns: environment values are
   visible via `/proc/<pid>/environ` to the same user and root)
4. systemd credential `oxidation-web-token` in
   `$CREDENTIALS_DIRECTORY`

Generate and install one:

```sh
# Secure an existing file before overwriting it: redirection keeps its
# current mode, so a group/world-readable file would stay readable while
# the new token is written.
[ ! -e /etc/oxidation/web-token ] || chmod 600 /etc/oxidation/web-token
# umask 077 makes a new file 0600 from the moment it is created, instead
# of briefly 0644 under a typical umask 022 until a later chmod runs.
(umask 077; oxidation-web --generate-token > /etc/oxidation/web-token)
chmod 600 /etc/oxidation/web-token
oxidation-web --bind 127.0.0.1:9091 --token-file /etc/oxidation/web-token
```

If a token file was ever group/world-readable and the value may already
have been read, `chmod` alone is not enough: generate a fresh token as
above and restart `oxidation-web` so the old token (and session cookies
keyed by it) stop working.

Tokens must be 16–512 characters with no whitespace. The server
warns if the token file is group/world accessible, never logs the
token (including in errors and `Debug` output), and compares
candidates in constant time over the longer input. Failed attempts
are delayed 250 ms. A configured-but-unreadable or too-short token
is a hard startup error, never a silent fallback to no auth.

Clients:

```sh
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9091/api/status
# X-Oxidation-Token: $TOKEN is accepted as an equivalent header.
```

Browsers get a login page at `/` (401, no host data). It POSTs the
typed token to `/api/login` as a bearer credential, never in a URL,
so it stays out of history and proxy logs, and the server sets an
HttpOnly, `SameSite=Strict` session cookie:
`v1.<expiry-unix>.<HMAC-SHA256>`, keyed by the token, expiring
24 hours after login. The cookie never carries the token itself,
and the server enforces the signed expiry even if a client keeps
the cookie past `Max-Age`, so a leaked cookie is a credential for
at most 24 hours, not a permanent bearer token. Only the token
mints a session: a session cookie alone cannot log in or extend
itself. Re-login ignores any stale cookie the browser also sends,
so rotating the token cannot lock the operator out of signing in
again. `POST /api/logout` (credential-gated) clears the browser
cookie; cookie-authenticated logout must also pass the mutation
CSRF defence (`X-Oxidation-CSRF: 1` and `Origin` pinned to
`Host`), because the cookie is ambient same-site cross-origin
even under `SameSite=Strict`, while bearer logout needs no
such header; sessions are stateless, so a copied session value remains
valid until its expiry or a token rotation. Rotate the token to
revoke immediately. Login/logout are POSTs; the only other POSTs
are the opt-in mutation routes, disabled by default and separately
gated ([web-ui-mutations.md](web-ui-mutations.md)). The dashboard
is read-only until an operator enables them. Outside login, a
request presenting more than one credential (for example both a
header and the cookie) is rejected as ambiguous. Cookies issued
by older versions carried the raw token and are no longer
accepted; sign in again to get a session cookie.

A failed sign-in says which kind of failure it was. A wrong token
(401) points at re-copying the token from the host and warns that
5 failures within a minute lock sign-in from that address for
5 minutes. During that lockout the server answers 429 with
`Retry-After` and refuses even the correct token; the page says
so and gives the wait, instead of reporting the token as
rejected. If the dashboard cannot be reached at all, the page
says the token was not checked.

Without a token the server **refuses non-loopback binds** instead of
warning, and `--allow-lan` does not change that: the flag never
replaces auth. With a token, a non-loopback bind is still refused
until `--allow-lan` is passed, so editing `--bind` alone can never
quietly expose the dashboard. The escape hatch
`--allow-unauthenticated-nonloopback`
exists only for deployments where an authenticating proxy is the
sole possible client (for example a container network namespace);
it prints a loud warning and should not be used on a LAN.
Without a token the server also answers only requests whose `Host`
is `localhost`, `127.0.0.0/8`, or `[::1]` (any port; a request with
no `Host` is allowed). This blocks DNS rebinding, where a web page
points its own name at 127.0.0.1 to read the open dashboard. Other
names get 403: configure a token, or with the escape hatch above the
check is skipped because the proxy is the only client.

Token auth is a single shared secret, not per-user accounts: anyone
with the token sees host, service, journal, update, and storage data.
Rotate by replacing the file/credential and restarting the service;
existing session cookies stop working immediately because their
HMAC key is the old token. Per-user auth, if ever needed, belongs in the proxy
(OIDC/basic auth) or a future design, not in this crate.

The Storage panel loads on demand from the read-only `GET /api/storage`
endpoint, which uses the same token or session cookie as the other APIs.
It lists mounts visible to the server from `/proc/mounts` after filtering
common pseudo-filesystems. Size, used space, available space, and usage
percentage come from matching `df -hP` rows when available. Usage fields
without a matching row are `null` in the API.

## LAN serving (alpha opt-in)

Default remains loopback + token. Serving the dashboard directly
on a LAN is allowed in alpha only when **all three** opt-ins are
present; each one alone fails closed:

1. **Token** configured as above (mandatory, no exceptions).
2. **`--allow-lan`** (or `OXIDATION_WEB_ALLOW_LAN=1`) on the
   `oxidation-web` command line, with a non-loopback `--bind`.
   Startup prints a loud cleartext warning.
3. **Guard rule**: `9091` in `allow_tcp` **and** `web_sources`
   set to the LAN CIDR(s) in `/etc/oxidation/guard.conf`.
   `oxidation-guard` refuses to open 9091 without `web_sources`,
   refuses any `web_sources` entry outside private/link-local/ULA
   ranges (RFC1918, CGNAT/Tailscale `100.64.0.0/10`, `169.254.0.0/16`,
   `fc00::/7`, `fe80::/10` — a `/0` or public range is a hard
   error, not a warning), and meters new connections per source
   (`web_rate`, default 120/min, `0` disables) in front of the
   server's own failed-token lockout (5 failures/minute locks the
   source out for 5 minutes, correct token included, `429` with
   `Retry-After`).

Pure example — edit both files, then reboot (or restart the
service and re-apply the guard):

```ini
# /etc/oxidation/pure.conf: change the web service line to
service=web:/bin/oxidation-web --bind 0.0.0.0:9091 --allow-lan --token-file /var/lib/oxidation/web-token --drop-to-user nobody
```

```ini
# /etc/oxidation/guard.conf
allow_tcp=22,9091
web_sources=192.168.1.0/24
web_rate=120
```

Binding one LAN address (`--bind 192.168.1.50:9091`) instead of
`0.0.0.0` is tighter still. On the systemd appliance the same
opt-in is a socket drop-in (`ListenStream=` on the LAN address)
plus a service drop-in setting `OXIDATION_WEB_ALLOW_LAN=1`, a token
credential, and widening `IPAddressAllow=` from `localhost` to the
LAN CIDR; the shipped units stay loopback-only.

**Plain HTTP warning:** on the LAN path the token and the session
cookie cross the network in cleartext. Anyone who can sniff the
LAN (open Wi-Fi, a compromised host, a mirror port) can replay
them. That is the alpha tradeoff, accepted for trusted home/lab
LANs only. Do not port-forward 9091, do not put it on guest or
shared Wi-Fi, and prefer the TLS reverse proxy or SSH tunnel
below whenever the network is not fully trusted. Mutations stay
a separate opt-in and are not implied by `--allow-lan`.

Proof: `scripts/web-lan-qemu-proof.py` boots a minimal Pure guest
three times under QEMU user networking — default (external access
blocked), LAN opt-in (`/healthz` 200, no/wrong token 401, correct
token 200, cleartext warning in the serial log), and LAN bind with
`web_sources` naming a different LAN (guard blocks external
access) — plus host-side refusal checks for a LAN bind without
`--allow-lan` and without a token.

### systemd

The packaged unit ships disabled and loopback-only. To enable it
with a credential (preferred over a token file, since the unit uses
`DynamicUser=yes`):

```ini
# /etc/systemd/system/oxidation-web.service.d/token.conf
[Service]
LoadCredential=oxidation-web-token:/etc/oxidation/web-token
```

systemd copies the credential into a private tmpfs directory only
the service user can read; `oxidation-web` picks it up from
`$CREDENTIALS_DIRECTORY` with no further flags.

### Privilege drop after bind (Pure / root starts)

Where the service manager starts `oxidation-web` as root
(Oxidation Pure init does), `--drop-to-user NAME` (or
`$OXIDATION_WEB_DROP_USER`) keeps root only long enough to read
the token and bind the listener, then drops to NAME
(setgroups/setgid/setuid plus `no_new_privs`, verified) before
serving. The Pure service line drops to `nobody`. With a drop
configured the token file must be a regular non-symlink file,
mode 0600 or stricter, and not owned by the drop uid, so the
dropped process cannot rewrite its own credential. Under
systemd `DynamicUser=yes` the process is already unprivileged
and the flag is unnecessary. Proof:
`scripts/web-privsep-itest.sh` (user namespace, root bind and
token read, serving as uid 65534).

## TLS via reverse proxy (recommended deployment)

Keep `oxidation-web` on `127.0.0.1:9091` with a token, terminate TLS
in a proxy, and set `--cookie-secure` (or
`OXIDATION_WEB_COOKIE_SECURE=1`) so the login cookie is only sent
over HTTPS. The proxy must not strip `Authorization` or `Cookie`,
and must not be bypassable: the loopback bind plus host firewall
(`IPAddressAllow=localhost` in the unit) is what guarantees that.

Caddy (automatic certificates):

```caddyfile
oxidation.example.com {
	reverse_proxy 127.0.0.1:9091
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name oxidation.example.com;
    ssl_certificate     /etc/letsencrypt/live/oxidation.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/oxidation.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:9091;
        proxy_set_header Host $host;
        # Authorization and Cookie pass through by default; do not
        # add proxy_set_header Authorization "" or similar.
    }
}
```

Deployable examples live in `deploy/web-proxy/` (`Caddyfile.example`,
`nginx.conf.example`), carrying the loopback/token/`--cookie-secure`
warnings inline. `scripts/web-proxy-smoke.sh` exercises the whole
path locally: it starts `oxidation-web` on loopback with a generated
token and `--cookie-secure`, terminates TLS in a Caddy container
(`tls internal`, loopback only), and asserts `/healthz` is open while
`/api/status` is 401 without a token, 401 with a wrong token, 200
with the bearer token, and the login cookie carries `Secure` and
`HttpOnly`. It skips (exit 77) when the Caddy image is not present
locally and never pulls unless `OXIDATION_PROXY_SMOKE_PULL=1`.
Measured 2026-12-21 on the laptop: all six Caddy smoke checks passed;
the nginx example passed `nginx -t` and the same healthz/401/bearer
checks live behind a self-signed cert. That proves the proxy path and
fail-closed auth locally; it does not prove a public deployment,
certificate renewal, or firewalling on any real host.

Notes:

- Do not trust `X-Forwarded-For`/`X-Forwarded-Proto` in
  `oxidation-web`; it ignores them, deliberately. `--cookie-secure`
  is explicit operator configuration instead of a spoofable header.
- For a LAN-only host with no public name, use an internal CA or
  Caddy's local CA and distribute the root to clients; a self-signed
  cert users click through trains exactly the wrong habit.
- SSH forwarding (`ssh -L 9091:127.0.0.1:9091 <host>`) remains a
  fine no-proxy option; token auth still applies inside the tunnel,
  which protects against other local users on either end.
- mTLS at the proxy is a good second factor for fleet deployments,
  but it complements rather than replaces the token: the token is
  what the application itself checks if the proxy is misconfigured.

## Future native TLS

If `oxidation-web` ever terminates TLS itself, the bar is:

- An evaluated, maintained TLS library (rustls is the obvious
  candidate), adopted as a deliberate dependency-policy exception
  for this crate - not a std-only hand-rolled implementation.
- Certificate provisioning story (ACME or operator-supplied files
  via systemd credentials), reload without dropping the listener,
  and TLS 1.2+ only with modern cipher suites.
- The token check stays exactly as-is inside the TLS connection;
  TLS authenticates the server, the token authenticates the client.
- Fuzzing/interop tests against real clients before it ships
  enabled, and the reverse-proxy path remains supported.

Until then: loopback + token + proxy (or SSH tunnel) is the
supported remote-access story, with direct LAN serving as the
alpha opt-in above for trusted LANs only.
