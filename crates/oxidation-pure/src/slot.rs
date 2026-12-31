//! A/B slot state: the single source of truth shared by the UEFI
//! bootloader (`boot/oxidation-boot`, which carries a no_std copy of the
//! parse/decide logic in its `slot` module), the installer, and
//! `oxidation-abupdate`.
//!
//! On-disk format is fixed width (27 bytes) so the bootloader can update
//! it in place without changing file length:
//!
//! ```text
//! active=a
//! pending=b
//! tries=2
//! ```
//!
//! Lifecycle: installer writes `active=a pending=- tries=0`. An update
//! writes the new slot payload, then sets `pending=<other> tries=3`.
//! Each boot of the pending slot decrements `tries` before chainloading.
//! The running system confirms health (`mark_good`): `active=pending`,
//! `pending=-`. If tries run out first, the bootloader rolls back to
//! `active` and clears `pending`. Manual rollback (`rollback`) drops
//! a pending slot; with nothing pending (the update was already
//! promoted) it stages the other slot as pending with a fresh try
//! budget, so the previous system boots next and still falls back
//! to `active` if it cannot confirm health. No bootc, no systemd,
//! no OSTree.
//!
//! # Parse strictness
//!
//! [`SlotState::parse`] accepts exactly one spelling: the 27-byte
//! canonical form [`SlotState::render`] emits, with `pending` either
//! `-` or the slot that is not `active`, and `tries` a single digit.
//! Duplicate, missing, reordered, or unknown keys, whitespace or CRLF
//! line endings, a missing final newline, trailing junk, oversize
//! input, and `pending == active` are all malformed. This file is
//! machine state, not a config language (see
//! `docs/pure-boot-update.md`): every writer in the tree emits the
//! canonical form, so strictness rejects only hand-edited, torn, or
//! corrupted state, and the two parser copies can never disagree
//! about what a given file means. The bootloader copy in
//! `boot/oxidation-boot/src/slot.rs` implements the identical grammar
//! and carries the identical accept/reject test vectors; keep them
//! in lockstep.
//!
//! One deliberate leniency: `pending=-` with `tries > 0` stays legal.
//! No writer emits it, but it is unambiguous (both copies' `decide`
//! ignores `tries` when nothing is pending, and `mark_good` /
//! `rollback` clear it), and accepting it salvages a torn in-place
//! overwrite of a `mark_good` state instead of discarding the
//! promoted slot. `pending == active` gets no such pass: it would
//! let a health confirmation "promote" the slot that was already
//! active and mask a staging error.

use std::fmt;

/// Exact length of the canonical `slot.conf` form, in bytes.
pub const SLOT_CONF_LEN: usize = 27;

/// Try budget a manual rollback grants the previous slot: the
/// same default an update apply stages (`--tries 3`).
pub const ROLLBACK_TRIES: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn as_char(self) -> char {
        match self {
            Slot::A => 'a',
            Slot::B => 'b',
        }
    }
    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
    /// ESP directory holding this slot's kernel + initramfs.
    pub fn esp_dir(self) -> &'static str {
        match self {
            Slot::A => "EFI/oxidation/slot-a",
            Slot::B => "EFI/oxidation/slot-b",
        }
    }
    /// Root partition index (1-based GPT) for this slot in the Pure layout:
    /// p1 ESP, p2 root-a, p3 root-b, p4 var.
    pub fn root_partition(self) -> u32 {
        match self {
            Slot::A => 2,
            Slot::B => 3,
        }
    }
    /// ext4 volume label PID 1 requires on this slot's root
    /// partition before it will mount it.
    pub fn root_label(self) -> &'static str {
        match self {
            Slot::A => "root-a",
            Slot::B => "root-b",
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_char())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotState {
    pub active: Slot,
    pub pending: Option<Slot>,
    pub tries: u8,
}

impl Default for SlotState {
    fn default() -> Self {
        SlotState {
            active: Slot::A,
            pending: None,
            tries: 0,
        }
    }
}

impl SlotState {
    /// Parse the canonical 27-byte form, and nothing else.
    ///
    /// Byte layout: `active=<a|b>\npending=<-|a|b>\ntries=<0-9>\n`
    /// with `pending != active`. The length check runs first, so
    /// oversize input is rejected without scanning it. Callers hand
    /// in `&str`, so non-UTF-8 file content is rejected at the
    /// caller's `from_utf8` before this is reached. Identical
    /// grammar to the bootloader copy in
    /// `boot/oxidation-boot/src/slot.rs`.
    pub fn parse(text: &str) -> Option<SlotState> {
        let b = text.as_bytes();
        if b.len() != SLOT_CONF_LEN
            || &b[0..7] != b"active="
            || b[8] != b'\n'
            || &b[9..17] != b"pending="
            || b[18] != b'\n'
            || &b[19..25] != b"tries="
            || b[26] != b'\n'
            || !b[25].is_ascii_digit()
        {
            return None;
        }
        let active = match b[7] {
            b'a' => Slot::A,
            b'b' => Slot::B,
            _ => return None,
        };
        let pending = match b[17] {
            b'-' => None,
            b'a' => Some(Slot::A),
            b'b' => Some(Slot::B),
            _ => return None,
        };
        if pending == Some(active) {
            return None;
        }
        Some(SlotState {
            active,
            pending,
            tries: b[25] - b'0',
        })
    }

    /// Fixed-width rendering, always 27 bytes.
    pub fn render(&self) -> String {
        format!(
            "active={}\npending={}\ntries={}\n",
            self.active.as_char(),
            self.pending.map(|s| s.as_char()).unwrap_or('-'),
            self.tries.min(9)
        )
    }

    /// Bootloader decision: which slot to boot, and the state to persist
    /// before chainloading it.
    pub fn decide(&self) -> (Slot, SlotState) {
        let mut next = *self;
        match self.pending {
            Some(pending) if self.tries > 0 => {
                next.tries = self.tries - 1;
                (pending, next)
            }
            Some(_) => {
                // Tries exhausted without health confirmation: roll back.
                next.pending = None;
                next.tries = 0;
                (self.active, next)
            }
            None => (self.active, next),
        }
    }

    /// Stage an update into the inactive slot.
    pub fn stage_update(&self, tries: u8) -> (Slot, SlotState) {
        let target = self.active.other();
        (
            target,
            SlotState {
                active: self.active,
                pending: Some(target),
                tries: tries.min(9),
            },
        )
    }

    /// Running system confirms the pending slot is healthy.
    pub fn mark_good(&self) -> SlotState {
        match self.pending {
            Some(pending) => SlotState {
                active: pending,
                pending: None,
                tries: 0,
            },
            None => *self,
        }
    }

    /// Operator-forced rollback.
    ///
    /// With a slot pending (staged update not yet promoted), drop
    /// it: the active slot keeps booting. With nothing pending
    /// (the update was already promoted by `mark_good`), stage
    /// the other slot as pending with a fresh try budget: it
    /// boots next, `mark_good` promotes it back if healthy, and
    /// if it cannot confirm health the bootloader falls back to
    /// the current active slot exactly as for a failed update.
    /// Whether the other slot actually holds an installed system
    /// is not expressible in this state; the caller
    /// (`oxidation-abupdate rollback`) checks the disk before
    /// staging and refuses when there is nothing to roll back to.
    pub fn rollback(&self) -> SlotState {
        match self.pending {
            Some(_) => SlotState {
                active: self.active,
                pending: None,
                tries: 0,
            },
            None => SlotState {
                active: self.active,
                pending: Some(self.active.other()),
                tries: ROLLBACK_TRIES,
            },
        }
    }
}

/// Byte offset of the ext4 superblock in a filesystem image.
pub const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
/// Byte offset of the 16-byte volume label in an ext4 image
/// (superblock + 0x78) — the same field PID 1 reads.
pub const EXT4_LABEL_OFFSET: usize = EXT4_SUPERBLOCK_OFFSET + 0x78;
/// Length of the ext4 volume label field.
pub const EXT4_LABEL_LEN: usize = 16;
const EXT4_MAGIC_OFFSET: usize = EXT4_SUPERBLOCK_OFFSET + 0x38;
const EXT4_MAGIC: [u8; 2] = [0x53, 0xef];
const EXT4_RO_COMPAT_OFFSET: usize = EXT4_SUPERBLOCK_OFFSET + 0x64;
const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const EXT4_CHECKSUM_OFFSET: usize = EXT4_SUPERBLOCK_OFFSET + 0x3fc;

/// CRC-32C (Castagnoli) as ext4 stores it: reflected polynomial,
/// seed `0xffff_ffff`, no final inversion. Bitwise on purpose:
/// the only input is one 1020-byte superblock prefix, so a table
/// would buy nothing.
fn ext4_crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

fn ext4_metadata_csum(image: &[u8]) -> bool {
    let raw: [u8; 4] = image[EXT4_RO_COMPAT_OFFSET..EXT4_RO_COMPAT_OFFSET + 4]
        .try_into()
        .unwrap_or([0; 4]);
    u32::from_le_bytes(raw) & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM != 0
}

/// Validate that `image` starts with an ext4 filesystem whose
/// volume label field is sane, returning the current label.
///
/// Fails closed in plain English: a bundle `rootfs.img` that is
/// not ext4, is truncated, carries a garbage label, or (when
/// `metadata_csum` is on) has a superblock checksum that does
/// not match its contents must never be written to a slot root
/// partition, because PID 1 would refuse to boot it anyway.
pub fn ext4_volume_label(image: &[u8]) -> Result<String, String> {
    if image.len() < EXT4_SUPERBLOCK_OFFSET + 1024 {
        return Err(format!(
            "rootfs image is {} bytes, too small to hold an ext4 \
             superblock; refusing to write it to a slot root partition",
            image.len()
        ));
    }
    if image[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2] != EXT4_MAGIC {
        return Err("rootfs image is not an ext4 filesystem (superblock magic \
             missing); refusing to write it to a slot root partition"
            .to_string());
    }
    let field = &image[EXT4_LABEL_OFFSET..EXT4_LABEL_OFFSET + EXT4_LABEL_LEN];
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    if field[..end].iter().any(|b| !(0x20..0x7f).contains(b))
        || field[end..].iter().any(|&b| b != 0)
    {
        return Err("rootfs image ext4 volume label field is not printable \
             text padded with zeroes; refusing to write it to a slot \
             root partition"
            .to_string());
    }
    if ext4_metadata_csum(image) {
        let stored = u32::from_le_bytes(
            image[EXT4_CHECKSUM_OFFSET..EXT4_CHECKSUM_OFFSET + 4]
                .try_into()
                .unwrap_or([0; 4]),
        );
        let computed = ext4_crc32c(&image[EXT4_SUPERBLOCK_OFFSET..EXT4_CHECKSUM_OFFSET]);
        if stored != computed {
            return Err("rootfs image ext4 superblock checksum does not match \
                 its contents; refusing to write a corrupt filesystem \
                 to a slot root partition"
                .to_string());
        }
    }
    Ok(String::from_utf8_lossy(&field[..end]).into_owned())
}

/// The 16-byte label field for `slot`, zero-padded.
pub fn ext4_label_field(slot: Slot) -> [u8; EXT4_LABEL_LEN] {
    let mut field = [0_u8; EXT4_LABEL_LEN];
    field[..slot.root_label().len()].copy_from_slice(slot.root_label().as_bytes());
    field
}

/// Rewrite an ext4 image's volume label in place to `slot`'s root
/// label, returning the previous label.
///
/// One signed update bundle must serve both slots: the bundle
/// image is built once (labelled for whichever slot the builder
/// chose), so `apply` relabels it for the target slot instead of
/// forcing per-slot bundles. When `metadata_csum` is on, the
/// superblock checksum is recomputed over the relabelled
/// superblock, exactly as `e2label` does, so the kernel and
/// fsck still accept it. Validation runs first and fails closed
/// (see [`ext4_volume_label`]); on error the image is untouched.
pub fn relabel_ext4_image(image: &mut [u8], slot: Slot) -> Result<String, String> {
    let previous = ext4_volume_label(image)?;
    image[EXT4_LABEL_OFFSET..EXT4_LABEL_OFFSET + EXT4_LABEL_LEN]
        .copy_from_slice(&ext4_label_field(slot));
    if ext4_metadata_csum(image) {
        let checksum = ext4_crc32c(&image[EXT4_SUPERBLOCK_OFFSET..EXT4_CHECKSUM_OFFSET]);
        image[EXT4_CHECKSUM_OFFSET..EXT4_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&checksum.to_le_bytes());
    }
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every state `parse` can accept: active x pending x tries,
    /// minus `pending == active`.
    fn all_valid_states() -> Vec<SlotState> {
        let mut states = Vec::new();
        for active in [Slot::A, Slot::B] {
            for pending in [None, Some(Slot::A), Some(Slot::B)] {
                if pending == Some(active) {
                    continue;
                }
                for tries in 0..=9 {
                    states.push(SlotState {
                        active,
                        pending,
                        tries,
                    });
                }
            }
        }
        states
    }

    #[test]
    fn render_is_fixed_width_and_round_trips() {
        for state in [
            SlotState::default(),
            SlotState {
                active: Slot::B,
                pending: Some(Slot::A),
                tries: 3,
            },
        ] {
            let text = state.render();
            assert_eq!(text.len(), SLOT_CONF_LEN);
            assert_eq!(SlotState::parse(&text), Some(state));
        }
    }

    #[test]
    fn every_valid_state_round_trips_and_transitions_stay_parseable() {
        // 2 active x 2 legal pending values x 10 tries.
        assert_eq!(all_valid_states().len(), 40);
        for state in all_valid_states() {
            let text = state.render();
            assert_eq!(text.len(), SLOT_CONF_LEN);
            assert_eq!(SlotState::parse(&text), Some(state));
            // Every state the system can write next must parse too:
            // the bootloader persists decide()'s state, the updater
            // persists stage_update/mark_good/rollback states.
            let (boot, next) = state.decide();
            assert!(boot == state.active || Some(boot) == state.pending);
            for written in [
                next,
                state.stage_update(3).1,
                state.stage_update(0).1,
                state.stage_update(99).1,
                state.mark_good(),
                state.rollback(),
            ] {
                assert_eq!(
                    SlotState::parse(&written.render()),
                    Some(written),
                    "transition from {state:?} wrote unparseable {written:?}"
                );
            }
        }
    }

    #[test]
    fn pending_boots_until_tries_exhausted_then_rolls_back() {
        let mut state = SlotState::default().stage_update(2).1;
        let (slot, next) = state.decide();
        assert_eq!(slot, Slot::B);
        state = next;
        let (slot, next) = state.decide();
        assert_eq!(slot, Slot::B);
        state = next;
        assert_eq!(state.tries, 0);
        let (slot, next) = state.decide();
        assert_eq!(slot, Slot::A, "exhausted pending must roll back");
        assert_eq!(next.pending, None);
    }

    #[test]
    fn rollback_drops_pending_slot() {
        // Staged but not promoted: rollback cancels the update and
        // the active slot keeps booting.
        let state = SlotState::default().stage_update(3).1;
        assert_eq!(
            state.rollback(),
            SlotState {
                active: Slot::A,
                pending: None,
                tries: 0,
            }
        );
        // Same from the other direction, mid try-budget.
        let state = SlotState {
            active: Slot::B,
            pending: Some(Slot::A),
            tries: 1,
        };
        assert_eq!(state.rollback().active, Slot::B);
        assert_eq!(state.rollback().pending, None);
        assert_eq!(state.rollback().tries, 0);
    }

    #[test]
    fn rollback_after_promotion_stages_previous_slot() {
        // Update promoted to B: manual rollback must not be a
        // no-op. It stages A as pending with a fresh try budget.
        let promoted = SlotState::default().stage_update(3).1.mark_good();
        assert_eq!(promoted.active, Slot::B);
        let rolled = promoted.rollback();
        assert_eq!(
            rolled,
            SlotState {
                active: Slot::B,
                pending: Some(Slot::A),
                tries: ROLLBACK_TRIES,
            }
        );
        // Next boot is the previous slot, one try consumed.
        let (boot, next) = rolled.decide();
        assert_eq!(boot, Slot::A);
        assert_eq!(next.tries, ROLLBACK_TRIES - 1);
        // Healthy previous slot confirms and is promoted back.
        assert_eq!(
            next.mark_good(),
            SlotState {
                active: Slot::A,
                pending: None,
                tries: 0,
            }
        );
        // And rollback works symmetrically from A.
        let rolled = next.mark_good().rollback();
        assert_eq!(rolled.pending, Some(Slot::B));
        assert_eq!(rolled.tries, ROLLBACK_TRIES);
    }

    #[test]
    fn rollback_try_budget_falls_back_to_active() {
        // A previous slot that cannot confirm health must not
        // trap the machine: after the fresh budget is spent the
        // bootloader returns to the slot rollback was run from.
        let mut state = SlotState {
            active: Slot::B,
            pending: None,
            tries: 0,
        }
        .rollback();
        for _ in 0..ROLLBACK_TRIES {
            let (boot, next) = state.decide();
            assert_eq!(boot, Slot::A);
            state = next;
        }
        assert_eq!(state.tries, 0);
        let (boot, next) = state.decide();
        assert_eq!(boot, Slot::B, "exhausted rollback must fall back");
        assert_eq!(next.pending, None);
        assert_eq!(next.tries, 0);
    }

    #[test]
    fn mark_good_promotes_pending() {
        let state = SlotState::default().stage_update(3).1.mark_good();
        assert_eq!(state.active, Slot::B);
        assert_eq!(state.pending, None);
    }

    #[test]
    fn parse_accepts_only_canonical_spelling() {
        // Shared accept vectors: keep identical to the bootloader
        // copy's table in boot/oxidation-boot/src/slot.rs.
        for (text, active, pending, tries) in [
            ("active=a\npending=-\ntries=0\n", Slot::A, None, 0),
            ("active=a\npending=b\ntries=2\n", Slot::A, Some(Slot::B), 2),
            ("active=b\npending=a\ntries=9\n", Slot::B, Some(Slot::A), 9),
            ("active=b\npending=-\ntries=0\n", Slot::B, None, 0),
            // Deliberate leniency: no pending, tries ignored.
            ("active=b\npending=-\ntries=5\n", Slot::B, None, 5),
        ] {
            let state = SlotState::parse(text).expect("canonical form parses");
            assert_eq!(
                (state.active, state.pending, state.tries),
                (active, pending, tries)
            );
            // Accepted input is byte-identical to its rendering.
            assert_eq!(state.render(), text);
        }
    }

    #[test]
    fn parse_rejects_garbage() {
        // Shared reject vectors: keep identical to the bootloader
        // copy's table in boot/oxidation-boot/src/slot.rs.
        for text in [
            "",
            "active=x\n",
            "pending=b\n",
            "active=a\ntries=99\n",
            // Missing fields.
            "active=a\n",
            "active=a\npending=-\n",
            "active=a\ntries=0\n",
            "pending=-\ntries=0\n",
            // Duplicate keys, either value winning.
            "active=a\nactive=b\npending=-\ntries=0\n",
            "active=b\nactive=a\npending=-\ntries=0\n",
            "active=a\npending=b\npending=-\ntries=0\n",
            "active=a\npending=-\ntries=0\ntries=1\n",
            // Unknown keys and reordered keys.
            "active=a\npending=-\ntries=0\nextra=1\n",
            "pending=-\nactive=a\ntries=0\n",
            "active=a\ntries=0\npending=-\n",
            // pending == active.
            "active=a\npending=a\ntries=3\n",
            "active=b\npending=b\ntries=0\n",
            // Whitespace, CRLF, blank lines, missing final newline.
            "active=a\r\npending=-\r\ntries=0\r\n",
            "active=a\npending=-\ntries=0",
            "active=a\npending=-\ntries=0\n\n",
            "\nactive=a\npending=-\ntries=0\n",
            " active=a\npending=-\ntries=0\n",
            "active =a\npending=-\ntries=0\n",
            "active= a\npending=-\ntries=0\n",
            "active=a \npending=-\ntries=0\n",
            "active=a\npending=-\ntries=0 \n",
            "\u{feff}active=a\npending=-\ntries=0\n",
            // Trailing junk after a value (the old bootloader copy
            // read only the first value byte and accepted these).
            "active=abc\npending=-\ntries=0\n",
            "active=a\npending=bjunk\ntries=0\n",
            "active=a\npending=-\ntries=0junk\n",
            "active=a\npending=-\ntries=99\n",
            // Value spellings: case, empty, signed, zero-padded.
            "active=A\npending=-\ntries=0\n",
            "active=\npending=-\ntries=0\n",
            "active=a\npending=\ntries=0\n",
            "active=a\npending=-\ntries=\n",
            "active=a\npending=-\ntries=+3\n",
            "active=a\npending=-\ntries=-1\n",
            "active=a\npending=-\ntries=03\n",
            // Oversize: canonical form plus padding.
            "active=a\npending=-\ntries=0\npadding padding padding\n",
        ] {
            assert_eq!(SlotState::parse(text), None, "must reject {text:?}");
        }
    }

    #[test]
    fn single_byte_mutations_of_canonical_form_are_rejected_or_canonical() {
        // Every one-byte substitution in a canonical file either
        // produces another valid canonical state or is rejected;
        // there is no third, laxly-parsed outcome. This is the
        // torn/corrupted-write surface the strict grammar closes.
        let canonical = b"active=a\npending=b\ntries=2\n";
        for pos in 0..canonical.len() {
            for replacement in [b'a', b'b', b'-', b'0', b'9', b'\n', b'\r', b' ', b'=', 0] {
                let mut mutated = canonical.to_vec();
                mutated[pos] = replacement;
                let Ok(text) = std::str::from_utf8(&mutated) else {
                    continue;
                };
                if let Some(state) = SlotState::parse(text) {
                    assert_eq!(state.render(), text, "accepted non-canonical {text:?}");
                    assert_ne!(state.pending, Some(state.active));
                }
            }
        }
        // Truncations and extensions of the canonical form.
        let text = std::str::from_utf8(canonical).unwrap();
        for cut in 0..text.len() {
            assert_eq!(SlotState::parse(&text[..cut]), None);
        }
        assert_eq!(SlotState::parse(&format!("{text}\n")), None);
        assert_eq!(SlotState::parse(&format!("{text} ")), None);
    }

    #[test]
    fn pending_none_with_tries_is_ignored_not_fatal() {
        // Documented leniency (see module docs): decide boots the
        // active slot and ignores the stale count; rollback
        // replaces it with a fresh budget for the previous slot.
        let state = SlotState::parse("active=b\npending=-\ntries=5\n").unwrap();
        let (boot, next) = state.decide();
        assert_eq!(boot, Slot::B);
        assert_eq!(next, state);
        assert_eq!(state.rollback().pending, Some(Slot::A));
        assert_eq!(state.rollback().tries, ROLLBACK_TRIES);
    }

    /// Synthetic ext4 image: zeroed superblock with magic, the
    /// given label, and (optionally) metadata_csum + a correct
    /// superblock checksum.
    fn synthetic_ext4(label: &str, metadata_csum: bool) -> Vec<u8> {
        let mut image = vec![0_u8; EXT4_SUPERBLOCK_OFFSET + 1024];
        image[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2].copy_from_slice(&EXT4_MAGIC);
        image[EXT4_LABEL_OFFSET..EXT4_LABEL_OFFSET + label.len()].copy_from_slice(label.as_bytes());
        if metadata_csum {
            image[EXT4_RO_COMPAT_OFFSET..EXT4_RO_COMPAT_OFFSET + 4]
                .copy_from_slice(&EXT4_FEATURE_RO_COMPAT_METADATA_CSUM.to_le_bytes());
            let checksum = ext4_crc32c(&image[EXT4_SUPERBLOCK_OFFSET..EXT4_CHECKSUM_OFFSET]);
            image[EXT4_CHECKSUM_OFFSET..EXT4_CHECKSUM_OFFSET + 4]
                .copy_from_slice(&checksum.to_le_bytes());
        }
        image
    }

    #[test]
    fn relabel_ext4_image_serves_both_slots_from_one_bundle() {
        // The alternating-update regression: one bundle image
        // labelled root-b must land in slot A as root-a, and the
        // same image applied back to slot B as root-b again.
        for csum in [false, true] {
            let mut image = synthetic_ext4("root-b", csum);
            assert_eq!(relabel_ext4_image(&mut image, Slot::A).unwrap(), "root-b");
            assert_eq!(ext4_volume_label(&image).unwrap(), "root-a");
            assert_eq!(relabel_ext4_image(&mut image, Slot::B).unwrap(), "root-a");
            assert_eq!(ext4_volume_label(&image).unwrap(), "root-b");
            // Same-slot relabel is a no-op that still validates.
            assert_eq!(relabel_ext4_image(&mut image, Slot::B).unwrap(), "root-b");
            assert_eq!(ext4_volume_label(&image).unwrap(), "root-b");
        }
    }

    #[test]
    fn relabel_ext4_image_refuses_non_ext4_and_corruption() {
        // Truncated image.
        let mut short = vec![0_u8; 512];
        assert!(relabel_ext4_image(&mut short, Slot::A).is_err());
        // No ext4 magic.
        let mut not_ext4 = vec![0_u8; EXT4_SUPERBLOCK_OFFSET + 1024];
        let before = not_ext4.clone();
        assert!(relabel_ext4_image(&mut not_ext4, Slot::A).is_err());
        assert_eq!(not_ext4, before, "refusal must not touch the image");
        // Garbage (non-printable) label field.
        let mut garbage = synthetic_ext4("root-b", false);
        garbage[EXT4_LABEL_OFFSET + 3] = 0xff;
        assert!(relabel_ext4_image(&mut garbage, Slot::A).is_err());
        // Non-zero bytes after the label's NUL padding.
        let mut padded = synthetic_ext4("root-b", false);
        padded[EXT4_LABEL_OFFSET + 10] = b'x';
        assert!(relabel_ext4_image(&mut padded, Slot::A).is_err());
        // metadata_csum on but checksum does not match contents.
        let mut corrupt = synthetic_ext4("root-b", true);
        corrupt[EXT4_SUPERBLOCK_OFFSET + 0x10] ^= 0xff;
        let before = corrupt.clone();
        assert!(relabel_ext4_image(&mut corrupt, Slot::A).is_err());
        assert_eq!(corrupt, before, "refusal must not touch the image");
    }

    #[test]
    fn relabel_ext4_image_updates_superblock_checksum() {
        // After relabelling a metadata_csum image, the stored
        // checksum must match the new contents (e2label parity),
        // which ext4_volume_label re-verifies on every read.
        let mut image = synthetic_ext4("root-b", true);
        let old_checksum = image[EXT4_CHECKSUM_OFFSET..EXT4_CHECKSUM_OFFSET + 4].to_vec();
        relabel_ext4_image(&mut image, Slot::A).unwrap();
        assert_ne!(
            image[EXT4_CHECKSUM_OFFSET..EXT4_CHECKSUM_OFFSET + 4],
            old_checksum[..]
        );
        assert_eq!(ext4_volume_label(&image).unwrap(), "root-a");
    }
}
