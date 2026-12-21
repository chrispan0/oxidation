# Packaging

RPM-native, cosign signing, Syft SBOM, reproducible builds — for the
bootc image; see `docs/supply-chain.md`.

For the admin tools as installable RPMs on a conventional
Fedora/EL host:

- `oxidation-tools.spec` — one source package building the
  `oxidation-tools` metapackage plus `oxctl` and `oxpkg`
  subpackages. Offline, std-only cargo build; no vendoring.
- `docs/packaging.md` — local `rpmbuild` procedure (verified),
  rpmlint/mock notes and COPR setup (both UNTESTED: no COPR
  project exists yet, no EL10 build has run).

Known gap: no `LICENSE` file at the repo root yet, so the spec has
no `%license` line and rpmlint will warn until that lands.
