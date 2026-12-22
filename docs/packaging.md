# RPM packaging

The [RPM spec](../packaging/oxidation-tools.spec) builds one source package,
`oxidation-tools`, at version `0.1.0`. The `oxctl` and `oxpkg` subpackages
each install their binary under `%{_bindir}`. The `oxidation-tools`
metapackage installs both at the same version and release.

Both CLI crates use Rust edition 2021. `oxpkg` uses the in-tree
`oxidation-update` crate, and the three crates have no registry
dependencies. Cargo resolves the full workspace even when `-p` selects
specific packages, so the spec narrows workspace membership in RPM's
extracted build tree and regenerates its lockfile offline. The build and
tests use that lockfile and an isolated Cargo home. If these crates gain
registry dependencies, update the spec to use pinned, vendored sources.

Cargo declares `Apache-2.0`, matching the `LICENSE` file at the
repository root. The metapackage ships that file via a `%license`
entry.

## Local build

Install `rpm-build`, `cargo`, `rust`, `gcc`, and `git` on the build host.
Use the distribution's Cargo and Rust compiler. The spec declares
`BuildRequires: cargo` and `BuildRequires: rust` on both Fedora and EL10.
Red Hat documents `rust-toolset` as an installable package on RHEL 10.
**UNTESTED on EL10.** Check which packages the enabled target repositories
offer with `dnf repoquery cargo rust rust-toolset` before changing the
spec's dependency names. [Red Hat Rust Toolset documentation](https://docs.redhat.com/en/documentation/red_hat_developer_tools/1/pdf/using_rust_1.88.0_toolset/Red_Hat_Developer_Tools-1-Using_Rust_1.88.0_Toolset-en-US.pdf#page=9)

From the checkout root, build from a local Git snapshot. `git archive`
includes files tracked at the selected revision. The spec comes from the
working tree.

```sh
topdir=$(mktemp -d /tmp/oxidation-rpm.XXXXXX)
spec="$PWD/packaging/oxidation-tools.spec"
mkdir -p "$topdir/SOURCES" "$topdir/tmp"
git archive --format=tar.gz --prefix=oxidation-0.1.0/ \
  --output="$topdir/SOURCES/oxidation-0.1.0.tar.gz" HEAD

rpmspec -q --srpm "$spec"
rpmbuild --define "_topdir $topdir" --define "_tmppath $topdir/tmp" -bs "$spec"
rpmbuild --define "_topdir $topdir" --define "_tmppath $topdir/tmp" -bb "$spec"

rpm -qlp "$topdir"/RPMS/*/oxctl-*.rpm
rpm -qlp "$topdir"/RPMS/*/oxpkg-*.rpm
```

`-bs` writes the source RPM to `$topdir/SRPMS`. `-bb` compiles, runs
`%check`, and writes the binary RPMs under `$topdir/RPMS`.

**UNTESTED with the GitHub release archive.** Once the
[`v0.1.0` tag archive](https://github.com/chrispan0/oxidation/archive/refs/tags/v0.1.0.tar.gz)
is accessible, use the following in place of `git archive`, then run the
same build commands.

```sh
curl -fL https://github.com/chrispan0/oxidation/archive/refs/tags/v0.1.0.tar.gz \
  -o "$topdir/SOURCES/oxidation-0.1.0.tar.gz"
```

## rpmlint and Mock

**UNTESTED.** Neither `rpmlint` nor `mock` was installed on the verification
host. On a host with both tools installed and Mock access configured, lint
the spec and artifacts and rebuild the SRPM in clean chroots. Check the
available configs in `/etc/mock` and use the Fedora release and architecture
you intend to target.

```sh
rpmlint "$spec" "$topdir"/SRPMS/*.src.rpm "$topdir"/RPMS/*/*.rpm
mock -r alma+epel-10-x86_64 --rebuild "$topdir"/SRPMS/*.src.rpm
mock -r fedora-45-x86_64 --rebuild "$topdir"/SRPMS/*.src.rpm
```

## Fedora COPR

**UNTESTED.** This draft was prepared without creating a COPR project or
publishing RPMs.

1. Sign in to Fedora COPR with a Fedora Account and create a project named
   `oxidation`. Select `epel-10-x86_64` for EL10 and a supported Fedora
   chroot such as `fedora-45-x86_64`. Keep builder internet access disabled
   for the binary build. [COPR user guide](https://docs.copr.fedorainfracloud.org/user_documentation.html)
2. In **Builds**, choose **New Build** and submit one of these sources.

   - **Upload SRPM.** Upload the `oxidation-tools-*.src.rpm` produced by
     `rpmbuild -bs`. The SRPM includes the source archive.
   - **SCM.** Choose Git, use
     `https://github.com/chrispan0/oxidation.git` as the clone URL, set
     the committish to a branch or commit containing the spec, and use
     `packaging/oxidation-tools.spec` relative to the repository root.
     Select **make srpm** after the repository has a `.copr/Makefile`
     with an `srpm` target. That target must fetch the matching `Source0`
     archive during source preparation, run `rpmbuild -bs`, and place
     the SRPM in COPR's `$(outdir)`. The upload route is available with
     this draft. [COPR SCM build methods](https://docs.copr.fedorainfracloud.org/user_documentation.html#scm)
3. Select the target chroots, submit the build, and check the source
   preparation and binary build logs for each target. Verify that both
   CLI RPMs appear in the successful chroot results.
4. On a matching client, enable the project after it has a successful
   build. Use the project's actual COPR account name in place of `OWNER`.
   If the client cannot detect the chroot, use the project page's repo
   setup instructions for that target. [DNF COPR command](https://dnf-plugins-core.readthedocs.io/en/latest/copr.html) · [DNF5 COPR command](https://dnf5.readthedocs.io/en/stable/dnf5_plugins/copr.8.html)

   ```sh
   sudo dnf copr enable OWNER/oxidation
   sudo dnf install oxctl oxpkg
   ```

## Version bumps

1. Update both CLI crate versions together and refresh the workspace
   `Cargo.lock` for the source release.
2. Set the spec's `Version` to match, reset `Release` to `1%{?dist}`,
   and add a dated changelog entry. Update the local build example.
3. Publish the matching `v<version>` tag so that `Source0` resolves.
   Build the SRPM from that archive for release and rebuild on each target.
4. For a packaging-only change against the same source archive, keep
   `Version`, increment `Release` while retaining `%{?dist}`, and add
   a changelog entry.

## Signing

**UNTESTED.** For RPMs distributed directly, sign the final artifacts with
`rpmsign --addsign` using the configured release key. Distribute the
public key and its fingerprint through a trusted channel, then verify
with `rpmkeys --checksig`. COPR signs hosted RPMs with its project key.
Confirm the expected key fingerprint when DNF prompts for trust and
keep package signature checking enabled. Verify any signed Git tag
separately when preparing the source archive. [RPM signing manual](https://rpm.org/docs/6.0.x/man/rpmsign.1) · [COPR documentation](https://docs.copr.fedorainfracloud.org/)

## Package queries as JSON

- `oxpkg list [pattern] --json` prints an array with one object per installed
  RPM instance. Each object has `name`, `version`, `release`, and `arch` fields.
  The pattern matches the same case-insensitive substring as in the text
  listing. An empty result prints `[]` and exits successfully.
- `oxpkg info <pkg> --json` prints an object from the first record returned by
  `rpm -qi`. It includes fields RPM supplies, such as `name`, `version`,
  `release`, `arch`, `summary`, `license`, and `description`. Field names use
  lowercase with underscores in place of spaces, and values are strings or
  `null` for empty or `(none)` values. The list uses the same value convention.
- When the RPM lookup fails, `info --json` still falls back to `dnf info` in
  cache-only mode unless `--refresh` is supplied. On success the output is an
  object with `source` set to `"dnf"` and DNF's stdout in the `output` string.
  On failure the command retains DNF's exit status and prints diagnostics to
  stderr. As with `oxpkg history <pkg> --json`, errors are plain text.
