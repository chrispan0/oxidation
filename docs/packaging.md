# Packaging: RPM spec and COPR

Status, honestly: the spec in `packaging/oxidation-tools.spec` parses
(`rpmspec`) and its source RPM and binary RPMs build locally on
Fedora with `rpmbuild` (see "Local build" below; that run is the
proof, not this sentence). **No COPR project exists yet, nothing is
published, and no EL10 (AlmaLinux/RHEL-compatible) build has been
run.** Every COPR and EL10 step below is marked UNTESTED until
someone actually does it and updates this file. This is separate
from the bootc image: inside Oxidation itself the tools ship in the
image (`Containerfile`); the RPMs are for running `oxctl`/`oxpkg` on
a conventional Fedora/EL host and for a future package-based install
path.

## What the spec builds

One source package, `oxidation-tools` 0.1.0, three binary packages:

| Package | Contents |
| --- | --- |
| `oxidation-tools` | Metapackage: requires the other two, carries docs |
| `oxctl` | `%{_bindir}/oxctl` + `docs/oxctl.md` |
| `oxpkg` | `%{_bindir}/oxpkg`, `Recommends: rpm` (it shells out to rpm/dnf) |

Facts the spec relies on, all checkable in the repo:

- `crates/oxctl` and `crates/oxpkg` are both version 0.1.0, edition
  2021, license `MIT OR Apache-2.0`, std-only, **zero crates.io
  dependencies** (`oxpkg` path-depends on the also-std-only
  `crates/oxidation-update`). No vendoring, no network — a hard
  requirement for mock/COPR chroots. One wrinkle, found by actually
  building: the workspace `Cargo.lock` also pins the optional
  `russh` tree for `crates/oxidation-ssh`, and cargo resolves the
  whole workspace even for `-p oxctl`, so plain
  `cargo build --offline --locked` fails in a clean environment
  with `no matching package named russh found`. The spec `%prep`
  therefore prunes workspace `members` to
  oxctl/oxpkg/oxidation-update and drops the lockfile (regenerated
  trivially, since there are no external deps). Adding the first
  external dependency to these crates breaks the no-vendor story:
  run `cargo vendor`, add the vendor tree as `Source1`, and point
  `.cargo/config.toml` at it in `%prep` before expecting a chroot
  build to pass.
- The workspace release profile strips binaries, so the spec sets
  `%global debug_package %{nil}` instead of producing empty
  `-debuginfo` packages.
- **No `LICENSE` file exists in the repo yet**, so the spec has no
  `%license` line and rpmlint will warn. Fix at the repo root
  (`LICENSE-MIT`, `LICENSE-APACHE`), then add
  `%license LICENSE-MIT LICENSE-APACHE` to each `%files` section.
  Do not drop a license text into `packaging/` to silence the
  warning; that would misstate where the grant lives.
- `Source0` is the GitHub tag archive
  `.../archive/refs/tags/v0.1.0/oxidation-0.1.0.tar.gz`. It only
  resolves once a signed `v0.1.0` tag is pushed (the same tag the
  publish workflow in `docs/supply-chain.md` keys off). Until then,
  use the local-tarball build below.

## Local build (verified path)

Needs `rpm-build`, `cargo`, `gcc` on the build host. From a clean
checkout:

```sh
# Source tarball with the prefix %autosetup expects:
git archive --prefix=oxidation-0.1.0/ -o /tmp/oxidation-0.1.0.tar.gz HEAD

mkdir -p /tmp/oxrpm/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
cp /tmp/oxidation-0.1.0.tar.gz /tmp/oxrpm/SOURCES/
cp packaging/oxidation-tools.spec /tmp/oxrpm/SPECS/

# Source RPM only (fast spec/tarball sanity check):
rpmbuild --define "_topdir /tmp/oxrpm" -bs /tmp/oxrpm/SPECS/oxidation-tools.spec

# Full build: %build + %check (cargo test) + binary RPMs:
rpmbuild --define "_topdir /tmp/oxrpm" -ba /tmp/oxrpm/SPECS/oxidation-tools.spec

rpm -qlp /tmp/oxrpm/RPMS/*/oxctl-*.rpm
rpm -qlp /tmp/oxrpm/RPMS/*/oxpkg-*.rpm
```

Once the `v0.1.0` tag exists, `spectool -g -R
packaging/oxidation-tools.spec` (from `rpmdevtools`) fetches
`Source0` instead of the `git archive` step. UNTESTED: no tag yet.

Smoke-test the built binaries without installing:

```sh
mkdir -p /tmp/oxroot && cd /tmp/oxroot
rpm2cpio /tmp/oxrpm/RPMS/*/oxctl-*.rpm | cpio -idmv
./usr/bin/oxctl --help   # or: status
```

## rpmlint and mock (UNTESTED here)

Neither `rpmlint` nor `mock` was installed on the machine this was
written on, so neither has been run against this spec. Expected
rpmlint findings on first run: missing `%license` file (known, see
above) and possibly `no-manual-page-for-binary` for both tools
(there are no man pages yet; `docs/oxctl.md` is the closest thing).
Fix or explicitly waive each finding; do not bulk-disable checks.

```sh
sudo dnf install rpmlint mock        # UNTESTED
rpmlint packaging/oxidation-tools.spec /tmp/oxrpm/SRPMS/*.src.rpm
mock -r fedora-42-x86_64 /tmp/oxrpm/SRPMS/oxidation-tools-*.src.rpm
mock -r alma+epel-10-x86_64 /tmp/oxrpm/SRPMS/oxidation-tools-*.src.rpm
```

Chroot names drift between mock releases; list what your mock
actually ships (`ls /etc/mock/`) instead of trusting the names
above. The EL10 chroot is the one that matters and the one most
likely to bite: RHEL-family Rust has historically come via a
`rust-toolset` module/stream, so `BuildRequires: cargo` may not
resolve there as-is. Check with `dnf provides '*/cargo'` inside the
chroot and adjust the spec (or enable the stream in the chroot
config) based on evidence, then record the result here.

## COPR (UNTESTED: no project exists)

COPR is Fedora's public build service; it builds SRPMs in mock
chroots and hosts a signed dnf repo. It can target Fedora and
EPEL chroots, which is how an EL10 build would be published without
running our own koji. Nothing below has been done yet.

1. Create the project at <https://copr.fedorainfracloud.org/>
   (needs a Fedora account): name e.g. `oxidation`, enable the
   chroots we care about — current Fedora plus `epel-10-x86_64`
   (and `epel-10-aarch64` if we want ARM64 parity with the image).
   Leave "enable internet during build" **off**; the offline cargo
   build is a feature, and a build that needs the network is a bug
   to fix in the spec, not a toggle to flip.
2. Add the package. Two routes:
   - **Upload SRPM** (simplest first build): build the `.src.rpm`
     locally as above, upload it, COPR rebuilds it per chroot.
   - **SCM** (the durable route): point COPR at
     `https://github.com/chrispan0/oxidation`, spec path
     `packaging/oxidation-tools.spec`, and let it build from a
     commit/tag. This needs `Source0` to resolve, i.e. the
     `v0.1.0` tag pushed first, or a `.copr/Makefile` `srpm`
     target that runs `git archive` itself. The Makefile route is
     probably the right end state; it is also unwritten and
     UNTESTED.
3. Watch the first build per chroot. The expected failure, if any,
   is `cargo` not resolving in `epel-10` (see mock notes above).
   Fix in the spec, bump `Release`, rebuild; do not paper over it
   with a COPR-side hack that a local mock build cannot reproduce.
4. Once green, users enable it with
   `sudo dnf copr enable <owner>/oxidation` then
   `sudo dnf install oxidation-tools` (or just `oxctl`/`oxpkg`).
   COPR signs packages with its own per-project key and dnf
   verifies it on enable; that is COPR's signature, not ours, and
   it does not replace the cosign/SBOM story for the bootc image in
   `docs/supply-chain.md`. Do not claim otherwise in release notes.
5. Update this file with the real project URL, enabled chroots,
   and build results, and delete the UNTESTED markers that no
   longer apply.

## Version bumps

1. Bump `version` in `crates/oxctl/Cargo.toml` and
   `crates/oxpkg/Cargo.toml` together (the spec assumes they match;
   if they ever diverge, split the spec).
2. Set `Version:` in the spec to match, reset `Release:` to `1`,
   add a `%changelog` entry (`rpmdev-bumpspec` does the mechanics).
3. Tag `v<version>` (signed) so `Source0` resolves; rebuild the
   SRPM; upload or let COPR SCM pick up the tag.
4. A spec-only fix at the same upstream version bumps `Release:`
   (`1` -> `2`) and adds a changelog entry instead.
