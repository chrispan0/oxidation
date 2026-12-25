#!/usr/bin/env python3
"""Unit tests for scripts/pure_serial_markers.py and its wiring into
the sibling proof harnesses.

The alpha boot proof flaked on 2026-12-25 when a kernel printk
record interleaved into a serial marker; commit 48b7c7d fixed that
harness. The sibling harnesses (seed, boot-test, install, compose,
SELinux gate/soak, web-LAN) matched serial markers by raw substring
and shared the flake. These tests pin the shared tolerant matcher
(only whole timestamped printk records are stripped; userspace
splits, wrong suffixes and absent markers still fail; forbidden
strings split by printk are still detected) and that every sibling
harness actually uses the shared functions.

Run: python3 tests/test_pure_serial_markers.py
     (also wired into CI via tests/pure-alpha-boot-proof-check.sh)
"""
import importlib.util
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")
PRINTK = (b"[   42.123456] oxidation-guard drop: IN=eth0 OUT= "
          b"MAC=52:54:00:12:34:56 SRC=10.0.2.2 DST=10.0.2.15\n")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(SCRIPTS, filename))
    module = importlib.util.module_from_spec(spec)
    argv = sys.argv
    sys.argv = [filename]  # harnesses read argv at import
    try:
        spec.loader.exec_module(module)
    finally:
        sys.argv = argv
    return module


sys.path.insert(0, SCRIPTS)
import pure_serial_markers as markers  # noqa: E402


class MarkerSeenTest(unittest.TestCase):
    def test_str_transcript_and_marker(self):
        # File-reading harnesses (soak, web-LAN) hold serial as str.
        transcript = ("OXIDATION_PURE_FAIL_CLO" + PRINTK.decode()
                      + "SED no-seed\n")
        self.assertTrue(markers.marker_seen(
            transcript, "OXIDATION_PURE_FAIL_CLOSED"))
        self.assertTrue(markers.marker_seen(
            transcript.encode(), "OXIDATION_PURE_FAIL_CLOSED"))

    def test_userspace_split_and_wrong_suffix_still_fail(self):
        self.assertFalse(markers.marker_seen(
            b"OXIDATION_PURE_FAIL_CLO\nservice log\nSED\n",
            b"OXIDATION_PURE_FAIL_CLOSED"))
        self.assertFalse(markers.marker_seen(
            b"OXIDATION_PURE_FAIL_CLO" + PRINTK + b"OPEN\n",
            b"OXIDATION_PURE_FAIL_CLOSED"))
        self.assertFalse(markers.marker_seen(
            b"login:\n", b"OXIDATION_PURE_FAIL_CLOSED"))

    def test_forbidden_string_split_by_printk_still_detected(self):
        # Negative serial checks (crown jewels, permissive
        # fallback) must not be evadable by a printk split.
        jewel = b"-----BEGIN OPENSSH PRIV" + PRINTK + b"ATE KEY-----\n"
        self.assertTrue(markers.marker_seen(jewel, "PRIVATE KEY"))
        fallback = b"SELINUX=permissive-" + PRINTK + b"fallback\n"
        self.assertTrue(markers.marker_seen(
            fallback, "permissive-fallback"))


class MarkerCountTest(unittest.TestCase):
    def test_split_second_ready_counts(self):
        # Install proof waits for the second OXIDATION_PURE_READY.
        transcript = (b"OXIDATION_PURE_READY\n... reboot ...\n"
                      b"OXIDATION_PURE_REA" + PRINTK + b"DY\n")
        self.assertEqual(
            markers.marker_count(transcript, b"OXIDATION_PURE_READY"), 2)

    def test_absent_and_single(self):
        self.assertEqual(markers.marker_count(b"", b"READY"), 0)
        self.assertEqual(
            markers.marker_count(b"READY READY", "READY"), 2)


class SerialSearchTest(unittest.TestCase):
    def test_fingerprint_split_by_printk(self):
        transcript = (b"host_key=generated fingerprint=SHA256:ab"
                      + PRINTK + b"cd1234\n")
        match = markers.serial_search(
            r"host_key=generated fingerprint=(SHA256:\S+)", transcript)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), "SHA256:abcd1234")

    def test_intact_and_printk_internal_and_absent(self):
        match = markers.serial_search(
            r"SELINUX=(\w+)", b"SELINUX=enforcing\n" + PRINTK)
        self.assertEqual(match.group(1), "enforcing")
        # A pattern occurring only inside a printk record is still
        # found via the raw fallback.
        match = markers.serial_search(
            r"oxidation-guard (drop)", b"boot\n" + PRINTK)
        self.assertEqual(match.group(1), "drop")
        self.assertIsNone(markers.serial_search(
            r"SELINUX=enforcing", b"SELINUX=per" + PRINTK + b"missive\n"))


class SiblingWiringTest(unittest.TestCase):
    """Every serial-matching harness uses the shared matcher."""

    HARNESSES = [
        "pure-alpha-boot-proof.py",
        "pure-boot-test.py",
        "pure-seed-proof.py",
        "pure-compose-qemu-proof.py",
        "pure-install-proof.py",
        "pure-selinux-gate.py",
        "pure-selinux-soak.py",
        "web-lan-qemu-proof.py",
    ]

    def test_harnesses_share_marker_seen(self):
        for filename in self.HARNESSES:
            with self.subTest(harness=filename):
                module = load("harness_" + filename, filename)
                self.assertIs(module.marker_seen, markers.marker_seen)

    def test_install_and_gate_share_helpers(self):
        install = load("harness_install", "pure-install-proof.py")
        self.assertIs(install.marker_count, markers.marker_count)
        self.assertIs(install.serial_search, markers.serial_search)
        gate = load("harness_gate", "pure-selinux-gate.py")
        self.assertIs(gate.serial_search, markers.serial_search)


if __name__ == "__main__":
    unittest.main()
