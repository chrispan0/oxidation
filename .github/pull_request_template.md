## What

<!-- One topic. What changed, and why. Link the issue: Closes #NN -->

## Verified

<!-- Evidence, not intentions. Paste commands and results; attach logs for
     boot/AVC/ARM64 checks. Delete lines that do not apply, and say plainly
     what was NOT run (e.g. "qcow2 boot not run: needs rootful podman"). -->

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo build --workspace --locked && cargo test --workspace --locked`
- [ ] `tests/smoke.sh target/debug`
- [ ] `shellcheck scripts/*.sh tests/*.sh` (if shell changed)
- [ ] `scripts/build-image.sh` + `bootc container lint` (if image/rootfs/crates changed)
- [ ] Relative markdown links resolve; touched YAML parses (if docs/CI changed)
- [ ] No gradients in any brand/site asset; colours match brand/BRAND.md (if assets changed)

## Honest-claims check

- [ ] Nothing planned, stubbed, or scripted-but-unrun is described as shipped.
- [ ] Kernel/glibc/systemd/OpenSSH are not described as Rust or rewritten.
- [ ] No secrets, tokens, or known/default passwords added.

## Attribution

<!-- Who/what drafted this? Name any AI or local model used for offload
     (e.g. "drafted by local qwen3:30b-a3b via Ollama, QA'd by me"), or
     write "human-written". The contributor owns the result either way. -->

## Blockers / follow-ups

<!-- Anything left undone, and the issue that tracks it. -->
