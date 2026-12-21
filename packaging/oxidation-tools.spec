# Cargo.toml declares MIT OR Apache-2.0. Upstream ships no license text,
# so the file lists omit %%license entries.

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
# See docs/packaging.md for snapshot builds before the release tag exists.
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz#/oxidation-%{version}.tar.gz

# Confirm cargo and rust are available in the target EL10 repositories.
# RHEL 10 documents rust-toolset as the toolchain installation package.
BuildRequires:  cargo
BuildRequires:  gcc
BuildRequires:  rust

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
# Cargo resolves every workspace member, even when -p limits compilation.
# Keep the two CLI crates and the local path dependency of oxpkg.
sed -i -E '/^[[:space:]]*members[[:space:]]*=/c\members = ["crates/oxctl", "crates/oxpkg", "crates/oxidation-update"]' Cargo.toml

%build
export CARGO_HOME="$PWD/.cargo-home"
cargo generate-lockfile --offline
cargo build --release --offline --locked -p oxctl -p oxpkg

%install
install -D -m 0755 target/release/oxctl %{buildroot}%{_bindir}/oxctl
install -D -m 0755 target/release/oxpkg %{buildroot}%{_bindir}/oxpkg

%check
export CARGO_HOME="$PWD/.cargo-home"
cargo test --release --offline --locked -p oxctl -p oxpkg

%files
%doc README.md docs/packaging.md

%files -n oxctl
%{_bindir}/oxctl
%doc docs/oxctl.md

%files -n oxpkg
%{_bindir}/oxpkg

%changelog
* Mon Dec 21 2026 Chris Panetta <github@chrispanetta.com> - 0.1.0-1
- Initial packaging: oxidation-tools metapackage with oxctl and
  oxpkg subpackages, offline std-only cargo build.
