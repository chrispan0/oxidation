//! A/B slot state: the single source of truth shared by the UEFI
//! bootloader (`boot/oxidation-boot`, which carries a no_std copy of the
//! parse/decide logic), the installer, and `oxidation-abupdate`.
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
//! `active` and clears `pending`. No bootc, no systemd, no OSTree.

use std::fmt;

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
    /// p1 ESP, p2 root-a, p3 root-b, p4 data.
    pub fn root_partition(self) -> u32 {
        match self {
            Slot::A => 2,
            Slot::B => 3,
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
    pub fn parse(text: &str) -> Option<SlotState> {
        let mut state = SlotState::default();
        let mut seen_active = false;
        for line in text.lines() {
            let (key, value) = line.split_once('=')?;
            match (key, value) {
                ("active", "a") => {
                    state.active = Slot::A;
                    seen_active = true;
                }
                ("active", "b") => {
                    state.active = Slot::B;
                    seen_active = true;
                }
                ("pending", "a") => state.pending = Some(Slot::A),
                ("pending", "b") => state.pending = Some(Slot::B),
                ("pending", "-") => state.pending = None,
                ("tries", v) => {
                    state.tries = v.parse().ok()?;
                    if state.tries > 9 {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if seen_active {
            Some(state)
        } else {
            None
        }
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

    /// Operator-forced rollback: drop any pending slot.
    pub fn rollback(&self) -> SlotState {
        SlotState {
            active: self.active,
            pending: None,
            tries: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!(text.len(), 27);
            assert_eq!(SlotState::parse(&text), Some(state));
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
    fn mark_good_promotes_pending() {
        let state = SlotState::default().stage_update(3).1.mark_good();
        assert_eq!(state.active, Slot::B);
        assert_eq!(state.pending, None);
    }

    #[test]
    fn parse_rejects_garbage() {
        assert_eq!(SlotState::parse("active=x\n"), None);
        assert_eq!(SlotState::parse("pending=b\n"), None);
        assert_eq!(SlotState::parse("active=a\ntries=99\n"), None);
    }
}
