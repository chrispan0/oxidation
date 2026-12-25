# Security policy

Oxidation Pure (2.0 Bronze) is the current direction: a fully Rust
userspace on a Linux kernel, with named C exceptions, in alpha
(`docs/pure.md`, review pack `docs/pure-review-pack.md`). The 1.x
AlmaLinux/bootc appliance is frozen donor/reference code. Neither is
suitable for production use, no Pure artifact has been signed or
published yet, and no release is currently supported with security
updates. This policy describes how to report issues now, and the
process that applies once releases exist.

## Reporting a vulnerability

- Preferred: GitHub private vulnerability reporting for this repository
  (Security tab -> "Report a vulnerability"). This keeps the report private
  until a fix and advisory are ready. It was enabled and read back as
  `enabled=true` on 2026-12-23 UTC (see the
  [pre-publish checks](docs/publish-readiness.md#pre-publish-checks)). If
  the button is missing, use the fallback below and say so; do not put
  details in a public issue instead.
- If the button is missing, open a
  [GitHub issue](https://github.com/chrispan0/oxidation/issues/new/choose)
  with the "Security contact request" form. Say
  only that you have a security report and how to reach you. Do not name
  the component, and do not put exploit details, credentials, or
  proof-of-concept code in a public issue.
- Please include: affected version or image digest, component (base package,
  Oxidation Rust crate, installer, image build, or docs), impact, and
  reproduction steps. A minimal proof of concept helps; a working exploit
  is not required.
- Do not test against systems you do not own, and do not access or modify
  other people's data while researching.

## What to expect

Targets, not guarantees, while the project is in beta and single-maintainer:

| Step | Target |
| --- | --- |
| Acknowledge report | 3 business days |
| Initial triage / severity | 7 days |
| Fix or mitigation plan for critical/high | 14 days from triage |
| Public advisory | With the fixed image, or 90 days after report, whichever is sooner |

If a report is a duplicate, not a vulnerability, or belongs upstream
(AlmaLinux/RHEL kernel, systemd, OpenSSH, etc.), we will say so and point
to the right tracker. Upstream CVEs are handled per `docs/cve-process.md`.

## Supported versions

| Version | Supported |
| --- | --- |
| Pure alpha builds from `main` (2.0 Bronze) | Best effort only; alpha, no support window |
| `main` / `localhost/oxidation:dev` appliance builds | Best effort only |
| Azure beta tags (`v1.0.0`, `v1.1.0`) | No; beta, best effort, no support window has started |

The Azure beta is not a supported release and no support window has
started; automatic updates being on by default does not create one.
Once the first stable release ships, this table will list the supported
release streams and their end-of-life dates before that release is
announced. The [approved end-of-life policy](docs/eol-policy.md)
provides two years of security fixes per stable minor stream starting
with `v1.0.0`, subject to the AlmaLinux security support ceiling. At
EOL a stream's tag stops moving, so auto-update hosts must switch
streams manually to keep receiving fixes.

## Scope

In scope: the Pure userspace (PID 1, SSH, guard, containers, installer,
first-boot seed handling, rootfs/initramfs builders, artifact signing
pipeline), the Rust crates in `crates/` (including `oxctl`, `oxpkg`,
`oxidation-agent`, `oxidation-web`, and `oxidation-installer`), the
kernel donor pin and fetch, SELinux policy in `selinux/`, the frozen
bootc image definition, and update/rollback behaviour. Artifact
verification failures are security reports, not public bugs.

Out of scope: vulnerabilities in upstream EL10 packages with no Oxidation
change (report upstream; we still want to know so we can rebuild), social
engineering, and denial of service against GitHub or other third parties.

## Disclosure

Coordinated disclosure: please give us a chance to ship a fixed image
before publishing details. Reporters are credited in the advisory unless
they ask not to be. There is currently no bug bounty.

See `docs/security.md` for the security architecture and hardening
baseline, and `docs/cve-process.md` for CVE intake, rebuild, and advisory
process.
