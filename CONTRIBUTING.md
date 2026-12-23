# Contributing to Oxidation OS

Oxidation is a pre-alpha, Rust-first, RHEL-compatible server distribution:
an image-mode (bootc) layer on an AlmaLinux 10 bootc base, pinned by digest.
It is not production-ready and has no signed release yet. Contributions are
welcome; honest status reporting matters more than impressive claims.

Start with the [README](README.md), [getting started](docs/getting-started.md),
[architecture](docs/architecture.md), and [FAQ](docs/faq.md). Security reports
go through [SECURITY.md](SECURITY.md), never a public issue with exploit
details. Participation is covered by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Honest-claims rule (read first)

- The upstream Linux kernel, glibc, systemd (host PID 1), and OpenSSH are
  still C components from the EL10-family base. "Rust-first" describes the
  Oxidation management layer, tools, and services on top, not a rewritten
  kernel, libc, init, or SSH daemon. See
  [docs/rust-everywhere.md](docs/rust-everywhere.md) for the layered plan and
  what remains C, and why.
- Do not describe planned, stubbed, or scripted-but-unrun work as shipped.
  Known examples at the time of writing: an unsigned local KVM lab proved
  upgrade and rollback on older commits, but signed release-path proof
  remains open (see [release gates](docs/release-gates.md)),
  no image has been published or signed yet (the publish workflow exists;
  see [docs/supply-chain.md](docs/supply-chain.md)), `sudo-rs` ships for
  evaluation only and is not `/usr/bin/sudo`, and the installer does not
  write to disks yet.
- Every claim in a commit, PR, or doc should name its evidence: the command
  run, its output or exit status, and the environment. "Should work" is a
  hypothesis, not a result.
- Benchmarks and boot-time numbers must be measured on stated hardware;
  targets are labelled as targets. See
  [docs/benchmarks.md](docs/benchmarks.md).

## Setup

You need git, a Rust toolchain with `rustfmt` and `clippy`, and podman for image
work. `shellcheck` is needed for the shell lint gate. QEMU and
rootful podman are only needed for disk-image/boot work.

```sh
git clone https://github.com/chrispan0/oxidation.git
cd oxidation
cargo build --workspace --locked
cargo test --workspace --locked
scripts/build-image.sh        # bootc OCI image, rootless
```

Disk images need rootful podman because bootc-image-builder refuses
rootless podman. These two scripts never call sudo themselves:

```sh
podman save localhost/oxidation:dev | sudo podman load
sudo scripts/build-qcow2.sh   # qcow2 disk image
scripts/boot-test.sh          # QEMU boot test of that image
```

See [docs/build.md](docs/build.md) and
[docs/testing.md](docs/testing.md) for the full matrix and caveats.

## Worktrees and parallel work

Use a separate git worktree per task or track so parallel work never shares
a dirty tree:

```sh
git worktree add -b my-topic ../oxidation-my-topic main
cd ../oxidation-my-topic
```

- One topic per worktree and per PR. Do not mix drive-by refactors into a
  fix.
- Rebase onto current `main` before pushing; resolve conflicts in your
  branch, not by merging `main` into it.
- Remove the worktree when the branch lands:
  `git worktree remove ../oxidation-my-topic`.

## Commits: minor, signed, one change each

- Prefer many minor commits over one major commit. Each commit should build
  and pass the tests relevant to it on its own.
- Commits must be signed. SSH signing is the project norm:

  ```sh
  git config user.signingkey ~/.ssh/id_ed25519.pub
  git config gpg.format ssh
  git config commit.gpgsign true
  ```

  Register the same public key as a *signing* key on GitHub so commits show
  as verified. Copy this configuration into each new worktree if your git
  version does not share it.
- Subject line: short, imperative, prefixed by area where useful
  (`docs:`, `image:`, `selinux:`, `ci:`). The body explains why, and records
  evidence for any status claim (command run, result, blockers hit).
- Never commit secrets, private keys, tokens, or a known/default password
  for an image or ISO. Installer images must never ship a known password.

## AI and local-model offload: attribution

Using AI assistants or local models (for example a locally hosted Ollama
model) to draft code or text is allowed, with attribution and human QA:

- Say what did what, in the PR description and, where it shaped the change,
  the commit body: e.g. "Drafted by local qwen3:30b-a3b via Ollama;
  reviewed, corrected, and verified by <name>." Name the model when known.
- The human contributor owns the result: read every line, fix false claims
  and broken links, run the tests, and never paste model output that asserts
  something was built, booted, published, or signed without checking.
- Do not feed secrets, credentials, or private data to any model, local or
  hosted. Local models are preferred for bulk drafting precisely because
  they keep data on your machine and cost nothing per token.
- Generated brand assets must still follow the brand rules below; check
  them visually.

## Tests

Run what your change touches; CI runs the same gates. Full detail in
[docs/testing.md](docs/testing.md).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
tests/smoke.sh target/debug
shellcheck scripts/*.sh tests/*.sh
tests/boot-test-check.sh
scripts/docs-check.sh         # for doc changes: links, script references
scripts/build-image.sh        # for Containerfile/rootfs/crate changes
```

- Add unit tests beside the code they cover; `cargo test` should mean
  something.
- Image changes should also pass `bootc container lint` (the build runs it)
  and the in-image `oxctl status` smoke.
- Boot, upgrade/rollback, SELinux AVC, and ARM64 checks are not yet
  automated gates. If you run them manually, attach the log or exact output
  to the PR; do not report them as passing from a script existing.
- Docs changes: verify every relative link resolves to a real file, and
  that YAML you touched parses.

## Brand rules

Flat two-tone only, **no gradients** anywhere (logos, wallpapers, Plymouth
theme, site, docs imagery):

| Role | Colour |
|---|---|
| Rust | `#C75124` |
| Turquoise | `#2E8B7A` |
| Charcoal | `#0E1514` |
| Bone | `#F4E9DC` |

The logo is a ring of rust hexagons with exactly one turquoise segment and
an empty centre, on charcoal. Source of truth:
[brand/BRAND.md](brand/BRAND.md); exports are regenerated by
`brand/generate-exports.py`, not hand-edited.

## Pull requests

Use the PR template. In particular: state what was verified and how, list
blockers honestly, attribute any model offload, and keep the diff to one
topic. Small PRs that land beat large PRs that stall.

## Where to help

[docs/roadmap-issues.md](docs/roadmap-issues.md) lists prioritised,
issue-ready work with acceptance criteria, from the qcow2 boot test to the
first GHCR + Docker Hub publish. Comment on an issue before starting large work so two
people do not build the same thing.
