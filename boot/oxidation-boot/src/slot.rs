//! A/B slot state: the bootloader's no_std copy of the parse/decide
//! logic in `crates/oxidation-pure/src/slot.rs`. The grammar and the
//! accept/reject test vectors are identical in both copies; keep
//! them in lockstep. Slots are `b'a'` / `b'b'`; `pending` may be
//! `b'-'`.
//!
//! `slot.conf` is fixed width (27 bytes) so it can be updated in
//! place without changing file length:
//!
//! ```text
//! active=a
//! pending=b
//! tries=2
//! ```
//!
//! Parse accepts exactly that canonical form and nothing else:
//! duplicate, missing, reordered, or unknown keys, whitespace or
//! CRLF line endings, a missing final newline, trailing junk,
//! oversize input, and `pending == active` are all malformed.
//! Every writer in the tree (installer, `oxidation-abupdate`, this
//! bootloader) emits the canonical form, so strictness rejects only
//! hand-edited, torn, or corrupted state. One deliberate leniency,
//! shared with the crate copy: `pending=-` with `tries > 0` stays
//! legal and `decide` ignores the count, salvaging a torn
//! `mark_good` overwrite instead of discarding the promoted slot.

use alloc::format;
use alloc::string::String;

/// Exact length of the canonical `slot.conf` form, in bytes.
pub(crate) const SLOT_CONF_LEN: usize = 27;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlotState {
    pub(crate) active: u8,
    pub(crate) pending: u8,
    pub(crate) tries: u8,
}

impl Default for SlotState {
    fn default() -> Self {
        SlotState {
            active: b'a',
            pending: b'-',
            tries: 0,
        }
    }
}

impl SlotState {
    /// Parse the canonical 27-byte form, and nothing else.
    ///
    /// Byte layout: `active=<a|b>\npending=<-|a|b>\ntries=<0-9>\n`
    /// with `pending != active`. The length check runs first, so
    /// oversize input is rejected without scanning it. The caller
    /// hands in `&str`, so non-UTF-8 file content is rejected at
    /// its `from_utf8` before this is reached. Identical grammar
    /// to `crates/oxidation-pure/src/slot.rs`.
    pub(crate) fn parse(text: &str) -> Option<SlotState> {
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
            b'a' | b'b' => b[7],
            _ => return None,
        };
        let pending = match b[17] {
            b'-' | b'a' | b'b' => b[17],
            _ => return None,
        };
        if pending == active {
            return None;
        }
        Some(SlotState {
            active,
            pending,
            tries: b[25] - b'0',
        })
    }

    /// Fixed-width rendering: always 27 bytes, so an in-place overwrite
    /// never changes the file length.
    pub(crate) fn render(&self) -> String {
        format!(
            "active={}\npending={}\ntries={}\n",
            self.active as char,
            self.pending as char,
            self.tries.min(9)
        )
    }

    /// Decide which slot to boot and the state to persist before booting.
    /// Returns `(slot_to_boot, new_state)`.
    pub(crate) fn decide(&self) -> (u8, SlotState) {
        let mut next = *self;
        if self.pending == b'a' || self.pending == b'b' {
            if self.tries == 0 {
                // Pending slot never proved healthy: roll back.
                next.pending = b'-';
                return (self.active, next);
            }
            next.tries = self.tries - 1;
            return (self.pending, next);
        }
        (self.active, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_only_canonical_spelling() {
        // Shared accept vectors: keep identical to the crate
        // copy's table in crates/oxidation-pure/src/slot.rs.
        for (text, active, pending, tries) in [
            ("active=a\npending=-\ntries=0\n", b'a', b'-', 0),
            ("active=a\npending=b\ntries=2\n", b'a', b'b', 2),
            ("active=b\npending=a\ntries=9\n", b'b', b'a', 9),
            ("active=b\npending=-\ntries=0\n", b'b', b'-', 0),
            // Deliberate leniency: no pending, tries ignored.
            ("active=b\npending=-\ntries=5\n", b'b', b'-', 5),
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
        // Shared reject vectors: keep identical to the crate
        // copy's table in crates/oxidation-pure/src/slot.rs.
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
    fn every_valid_state_round_trips_and_decide_stays_parseable() {
        // 2 active x 2 legal pending values x 10 tries.
        let mut count = 0;
        for active in [b'a', b'b'] {
            for pending in [b'-', b'a', b'b'] {
                if pending == active {
                    continue;
                }
                for tries in 0..=9 {
                    count += 1;
                    let state = SlotState {
                        active,
                        pending,
                        tries,
                    };
                    let text = state.render();
                    assert_eq!(text.len(), SLOT_CONF_LEN);
                    assert_eq!(SlotState::parse(&text), Some(state));
                    let (boot, next) = state.decide();
                    assert!(boot == active || boot == pending);
                    assert_eq!(SlotState::parse(&next.render()), Some(next));
                }
            }
        }
        assert_eq!(count, 40);
    }

    #[test]
    fn pending_boots_until_tries_exhausted_then_rolls_back() {
        let mut state = SlotState::parse("active=a\npending=b\ntries=2\n").unwrap();
        let (slot, next) = state.decide();
        assert_eq!(slot, b'b');
        state = next;
        let (slot, next) = state.decide();
        assert_eq!(slot, b'b');
        state = next;
        assert_eq!(state.tries, 0);
        let (slot, next) = state.decide();
        assert_eq!(slot, b'a', "exhausted pending must roll back");
        assert_eq!(next.pending, b'-');
    }
}
