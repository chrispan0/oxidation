# Oxidation admin tools: oxctl + oxpkg.
#
# One source package, two binary subpackages, plus an "oxidation-tools"
# metapackage that pulls in both. Both crates are std-only Rust with no
# crates.io dependencies (oxpkg path-depends on the also-std-only
# oxidation-update crate), so the build is fully offline and no
# vendoring tarball is needed. Caveat: the workspace Cargo.lock also
# pins the optional russh tree for crates/oxidation-ssh, and cargo
# resolves the whole workspace even for -p oxctl, so a plain
# --offline --locked build fails in a clean chroot (verified locally:
# "no matching package named russh found"). %%prep therefore prunes
# the workspace to the three crates actually built and drops the
# lockfile; with zero external deps the regenerated lock is trivial.
# If an external dependency is ever added to these crates, this
# stops being true: vendor
# it (cargo vendor) and add the vendor tree as Source1 before relying
# on COPR/mock builds, which have no network.
#
# Target: AlmaLinux 10 / RHEL-compatible (the Oxidation base) and
# Fedora via COPR. See docs/packaging.md for build/COPR procedure and
# for what is and is not verified.
#
# FIXME(license): the repo declares "MIT OR Apache-2.0" in Cargo.toml
# but ships no LICENSE file yet, so there is no %%license line below.
# rpmlint will (correctly) warn until LICENSE-MIT/LICENSE-APACHE land
# at the repo root; add "%%license LICENSE-MIT LICENSE-APACHE" to each
# %%files section then. Do not fake a license file in packaging/.

# The workspace release profile sets strip=true, so there is no usable
# debuginfo to split out; asking rpmbuild for a -debuginfo package
# would fail or produce an empty one.
%global debug_package %{nil}

Name:           oxidation-tools
Version:        0.1.0
Release:        1%{?dist}
Summary:        Oxidation OS admin tools (oxctl and oxpkg)
License:        MIT OR Apache-2.0
URL:            https://github.com/chrispan0/oxidation
# Requires a v%%{version} tag on GitHub. Until that tag exists, build
# from a local git-archive tarball instead (docs/packaging.md).
Source0:        %{url}/archive/refs/tags/v%{version}/oxidation-%{version}.tar.gz

# Fedora: cargo pulls in rust. EL10: verify the provider in your
# chroot (dnf provides '*/cargo'); RHEL-family rust may come from a
# rust-toolset module/stream rather than a plain cargo package, in
# which case adjust here or enable the stream in the COPR chroot.
# gcc is the linker driver rustc shells out to.
BuildRequires:  cargo
BuildRequires:  gcc

# Metapackage: installing oxidation-tools gets both tools.
Requires:       oxctl = %{version}-%{release}
Requires:       oxpkg = %{version}-%{release}

%description
Metapackage for the Oxidation OS admin tools. Installs oxctl (system
status, update/rollback, doctor) and oxpkg (read-only RPM/dnf window
for an immutable, image-mode rootfs). The tools themselves live in
the oxctl and oxpkg subpackages; this package only carries docs.

%package -n oxctl
Summary:        Oxidation admin CLI: status, update, rollback, doctor

%description -n oxctl
oxctl is the Oxidation OS admin CLI. Read-only probes by default
(status, doctor, update check, rollback list read /proc, /sys and,
when present, bootc/systemctl). The only mutating paths are
"update --apply" and "rollback --apply", which require root and
bootc and print exactly what they run. On a non-bootc host every
probe reports that plainly instead of faking an atomic-update state.
bootc and systemd are probed at runtime if present; neither is a
hard dependency, so oxctl also runs on a plain Fedora/EL host.

%package -n oxpkg
Summary:        RPM-compatible package CLI for an immutable rootfs
# oxpkg shells out to rpm/dnf for its read-only queries. Weak dep:
# oxpkg still runs (and explains itself) on a host without them.
Recommends:     rpm

%description -n oxpkg
oxpkg is a read-only window onto rpm/dnf (search, info, list, query,
provides, requires, verify) for Oxidation's image-mode (bootc/OSTree)
rootfs, plus an honest refusal for install/remove/upgrade on
immutable hosts that spells out the image-rebuild path instead. It
does not reimplement dnf's solver.

%prep
%autosetup -n oxidation-%{version}
# Prune the workspace to the crates this package builds (see header:
# the full workspace lockfile drags in oxidation-ssh optional russh
# tree, which breaks offline chroot builds).
sed -i "s|^members=.*|members=[\"crates/oxctl\",\"crates/oxpkg\",\"crates/oxidation-update\"]|" Cargo.toml
grep -q "crates/oxidation-update" Cargo.toml
rm -f Cargo.lock

%build
export CARGO_HOME="$PWD/.cargo-home"
export CARGO_NET_OFFLINE=true
cargo build --release --offline -p oxctl -p oxpkg

%install
install -D -m 0755 target/release/oxctl %{buildroot}%{_bindir}/oxctl
install -D -m 0755 target/release/oxpkg %{buildroot}%{_bindir}/oxpkg

%check
export CARGO_HOME="$PWD/.cargo-home"
export CARGO_NET_OFFLINE=true
cargo test --release --offline -p oxctl -p oxpkg

%files
%doc README.md packaging/README.md

%files -n oxctl
%{_bindir}/oxctl
%doc docs/oxctl.md

%files -n oxpkg
%{_bindir}/oxpkg

%changelog
* Mon Dec 21 2026 Chris Panetta <github@chrispanetta.com> - 0.1.0-1
- Initial packaging: oxidation-tools metapackage with oxctl and
  oxpkg subpackages, offline std-only cargo build.
