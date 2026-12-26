//! Library surface of the legacy installer: only the separable
//! pure logic. The installer itself is a binary (answer-file
//! parsing, hardware probes, rehearsal gate); exposing `gpt`
//! here lets the fuzz crate drive the GPT writer and verifier
//! as a round-trip without
//! pulling the binary's host-facing modules into the fuzz audit
//! surface. The binary compiles the same `gpt.rs` as a module,
//! so there is one implementation.

pub mod gpt;
