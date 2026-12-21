# Cargo.toml declares MIT OR Apache-2.0. Upstream ships no license text,
# so the file lists omit %%license entries.

# The upstream release profile strips binaries. Skip debuginfo subpackages.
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
Installs both Oxidation OS command-line tools, oxctl and oxpkg.

%package -n oxctl
Summary:        Oxidation admin CLI: status, update, rollback, doctor

%description -n oxctl
oxctl reports system status, runs diagnostics, and manages update and
rollback operations on supported Oxidation OS hosts.

%package -n oxpkg
Summary:        RPM-compatible package CLI for an immutable rootfs
Recommends:     rpm

%description -n oxpkg
oxpkg wraps RPM and DNF for package queries on Oxidation OS and provides
image rebuild guidance for package changes on immutable hosts.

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
