import importlib.util, pathlib, unittest
spec = importlib.util.spec_from_file_location(
    "dashboard", pathlib.Path(__file__).with_name("dashboard.py"))
dash = importlib.util.module_from_spec(spec); spec.loader.exec_module(dash)

class AggTest(unittest.TestCase):
    def test_v2_aggregates_and_unknown_excluded(self):
        recs = [
            {"_day": "2026-12-23", "os_version": "1.0.0 (Azure)", "codename": "azure",
             "arch": "x86_64", "update_channel": "beta", "hardware_class": "vm-medium",
             "boot_success": True, "update_success": True, "failure_reason": "none"},
            {"_day": "2026-12-23", "os_version": "1.0.0 (Azure)", "codename": "azure",
             "arch": "aarch64", "update_channel": "beta", "hardware_class": "sbc",
             "boot_success": False, "update_success": "unknown",
             "failure_reason": "kernel-panic"},
            {"_day": "2026-12-23", "os_version": "1.0.0 (Azure)", "arch": "x86_64",
             "hardware_class": "unknown", "boot_success": "unknown",
             "update_success": False},
        ]
        a = dash.agg(recs)
        self.assertEqual(a["total_records"], 3)
        self.assertEqual(a["boot_reports"], 2)
        self.assertEqual(a["boot_success_rate"], 0.5)
        self.assertEqual(a["update_success_rate"], 0.5)
        self.assertEqual(a["by_codename"], {"azure": 3})
        self.assertEqual(a["by_channel"], {"beta": 3})
        self.assertEqual(a["failure_reasons"]["kernel-panic"], 1)

if __name__ == "__main__":
    unittest.main()


class LoadTest(unittest.TestCase):
    def test_dedup_legacy_version_and_distinct_installs(self):
        import json, os, tempfile
        lines = []
        def rec(day, iid, ver, boot=True):
            return f'{day} ' + json.dumps({
                "schema": 2, "install_id": iid, "os_version": ver,
                "codename": "azure", "arch": "x86_64",
                "update_channel": "beta", "update_success": True,
                "boot_success": boot, "failure_reason": "none",
                "hardware_class": "vm-medium"})
        a, b = "a" * 32, "b" * 32
        lines = [rec(20810, a, "10"), rec(20810, a, "10"),          # duplicate send
                 rec(20810, a, "10", boot=False),                    # same day, last wins
                 rec(20811, a, "1.0.0"),                             # next day, same install
                 rec(20811, b, "10.0"),                              # second install, legacy
                 "deleted 20811 " + "c" * 32]                        # tombstone ignored
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("\n".join(lines) + "\n"); path = f.name
        old = dash.STORE; dash.STORE = path
        try:
            recs = dash.load(); a_agg = dash.agg(recs)
        finally:
            dash.STORE = old; os.unlink(path)
        self.assertEqual(a_agg["total_records"], 3)
        self.assertEqual(a_agg["opt_in_installs_estimate"], 2)
        self.assertEqual(a_agg["by_version"], {"1.0.0 (Azure)": 3})
        self.assertEqual(a_agg["boot_reports"], 3)
        self.assertAlmostEqual(a_agg["boot_success_rate"], 2 / 3)
        # No identifier material in aggregates.
        self.assertNotIn(a, json.dumps(a_agg))
        self.assertNotIn(chr(34)+"_install"+chr(34)+":", json.dumps(a_agg))
