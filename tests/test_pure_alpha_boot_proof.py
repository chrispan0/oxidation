#!/usr/bin/env python3
"""Unit tests for the serial marker matcher, the console
controlling-tty warning scanner, and the leg-6 corrupted
slot.conf constants/helpers in scripts/pure-alpha-boot-proof.py.

The alpha boot proof's no-seed leg flaked on 2026-12-25 when a kernel
printk record (nft "oxidation-guard drop:" at loglevel=7) interleaved
into the OXIDATION_PURE_FAIL_CLOSED marker on the shared serial
console. These tests pin the split-tolerant matching and, just as
importantly, that non-kernel output splitting or replacing a marker
still does not match (the fail-closed assertions are not weakened).

Run: python3 tests/test_pure_alpha_boot_proof.py
     (also wired into CI via tests/pure-alpha-boot-proof-check.sh)
"""
import importlib.util
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "pure_alpha_boot_proof",
    os.path.join(REPO, "scripts", "pure-alpha-boot-proof.py"))
proof = importlib.util.module_from_spec(SPEC)
_argv = sys.argv
sys.argv = ["pure-alpha-boot-proof.py"]  # harness reads argv at import
try:
    SPEC.loader.exec_module(proof)
finally:
    sys.argv = _argv

MARKER = b"OXIDATION_PURE_FAIL_CLOSED"
PRINTK = (b"[   42.123456] oxidation-guard drop: IN=eth0 OUT= "
          b"MAC=52:54:00:12:34:56 SRC=10.0.2.2 DST=10.0.2.15\n")

class MarkerSeenTest(unittest.TestCase):
    def test_plain_marker(self):
        self.assertTrue(proof.marker_seen(b"... " + MARKER + b" x\n", MARKER))
        self.assertTrue(proof.marker_seen(MARKER, "OXIDATION_PURE_FAIL_CLOSED"))

    def test_absent_marker(self):
        self.assertFalse(proof.marker_seen(b"login:\n", MARKER))
        self.assertFalse(proof.marker_seen(b"", MARKER))

    def test_printk_splits_marker(self):
        # The 2026-12-25 flake, verbatim shape.
        transcript = (b"OXIDATION_PURE_FAIL_CLO" + PRINTK +
                      b"SED no-seed; network services withheld\nlogin: ")
        self.assertTrue(proof.marker_seen(transcript, MARKER))

    def test_printk_between_lines(self):
        transcript = b"wizard\n" + PRINTK + MARKER + b"\n"
        self.assertTrue(proof.marker_seen(transcript, MARKER))

    def test_multiple_printks_split_marker(self):
        transcript = (b"OXIDATION_PURE_" + PRINTK + b"FAIL_" +
                      PRINTK + b"CLOSED\n")
        self.assertTrue(proof.marker_seen(transcript, MARKER))

    def test_printk_variants(self):
        for record in (b"<6>[42.1] oxidation-guard drop: x\r\n",
                       b"[0.000000] kernel: boot\r\n"):
            transcript = b"OXIDATION_PURE_FAIL_CLO" + record + b"SED\n"
            self.assertTrue(proof.marker_seen(transcript, MARKER), record)

    def test_incomplete_printk_does_not_match_yet(self):
        # No newline yet: the record may still be arriving; a later
        # poll with the completed record (and marker suffix) matches.
        partial = b"OXIDATION_PURE_FAIL_CLO[   42.123456] oxidation-guard drop:"
        self.assertFalse(proof.marker_seen(partial, MARKER))

    def test_userspace_split_does_not_match(self):
        transcript = b"OXIDATION_PURE_FAIL_CLO\nsome service log line\nSED\n"
        self.assertFalse(proof.marker_seen(transcript, MARKER))

    def test_wrong_suffix_across_printk_does_not_match(self):
        transcript = b"OXIDATION_PURE_FAIL_CLO" + PRINTK + b"OPEN\n"
        self.assertFalse(proof.marker_seen(transcript, MARKER))

    def test_normalize_preserves_non_printk_bytes(self):
        transcript = b"[oxidation] starting\n" + PRINTK + b"login: "
        self.assertEqual(proof.normalize_serial(transcript),
                         b"[oxidation] starting\nlogin: ")

class CttyWarningsTest(unittest.TestCase):
    def test_clean_console_transcript(self):
        transcript = (b"Oxidation Pure 2.4.0-alpha Bronze\n"
                      b"oxidation login: oxidation\nWelcome, oxidation.\n"
                      b"[1]+Stopped\tsleep 30\n[1]+Running\tsleep 30\n")
        self.assertEqual(proof.ctty_warnings(transcript), [])

    def test_getty_ctty_warning_detected(self):
        transcript = (b"oxidation-init[pure]: getty: could not acquire "
                      b"controlling tty on /dev/ttyS0 (TIOCSCTTY refused)\n"
                      b"oxidation login: \n")
        warnings = proof.ctty_warnings(transcript)
        self.assertEqual(len(warnings), 1)
        self.assertIn("TIOCSCTTY", warnings[0])

    def test_job_control_warning_detected_in_str(self):
        transcript = "sh: cannot set terminal process group\nno job control\n"
        self.assertEqual(len(proof.ctty_warnings(transcript)), 2)

class SlotConfLegTest(unittest.TestCase):
    """Leg 6 corrupt spellings and expected bootloader log lines.
    The byte counts are load-bearing: the bootloader logs the
    malformed file length, and the leg waits for that exact line.
    Canonical slot.conf is 27 bytes (docs/pure-boot-update.md)."""

    def test_crlf_spelling(self):
        self.assertEqual(
            proof.SLOT_CONF_CRLF,
            b"active=a\r\npending=-\r\ntries=0\r\n")
        self.assertEqual(len(proof.SLOT_CONF_CRLF), 30)
        self.assertEqual(
            proof.malformed_log(proof.SLOT_CONF_CRLF),
            "slot.conf malformed (30 bytes), defaulting to slot a")

    def test_pending_eq_active_spelling(self):
        # Canonical length, illegal state: pending names the
        # active slot. If the parser accepted it, B would boot.
        self.assertEqual(proof.SLOT_CONF_PENDING_EQ_ACTIVE,
                         b"active=b\npending=b\ntries=3\n")
        self.assertEqual(len(proof.SLOT_CONF_PENDING_EQ_ACTIVE), 27)
        self.assertEqual(
            proof.malformed_log(proof.SLOT_CONF_PENDING_EQ_ACTIVE),
            "slot.conf malformed (27 bytes), defaulting to slot a")

    def test_fallback_persisted_state_is_canonical(self):
        self.assertEqual(proof.SLOT_CONF_FALLBACK_B,
                         b"active=b\npending=-\ntries=0\n")
        self.assertEqual(len(proof.SLOT_CONF_FALLBACK_B), 27)
        self.assertNotIn(b"\r", proof.SLOT_CONF_FALLBACK_B)

    def test_esp_offset_is_gpt_first_usable(self):
        # FIRST_USABLE_LBA 2048 x 512-byte sectors = 1 MiB; mtools
        # addresses the ESP inside the disk image at this offset.
        self.assertEqual(proof.ESP_OFFSET, 2048 * 512)
        self.assertEqual(proof.esp_image("disk.img"),
                         "disk.img@@1048576")
        self.assertEqual(proof.SLOT_CONF_ESP_PATH,
                         "::/EFI/oxidation/slot.conf")

if __name__ == "__main__":
    unittest.main()
