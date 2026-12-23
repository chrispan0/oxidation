import importlib.util, pathlib, unittest
spec = importlib.util.spec_from_file_location(
    "dashboard", pathlib.Path(__file__).with_name("dashboard.py"))
dash = importlib.util.module_from_spec(spec); spec.loader.exec_module(dash)

class AggTest(unittest.TestCase):
    def test_v2_aggregates_and_unknown_excluded(self):
        recs = [
            {"_day": "2026-12-23", "os_version": "10.0", "codename": "azure",
             "arch": "x86_64", "update_channel": "beta", "hardware_class": "vm-medium",
             "boot_success": True, "update_success": True, "failure_reason": "none"},
            {"_day": "2026-12-23", "os_version": "10.0", "codename": "azure",
             "arch": "aarch64", "update_channel": "beta", "hardware_class": "sbc",
             "boot_success": False, "update_success": "unknown",
             "failure_reason": "kernel-panic"},
            {"_day": "2026-12-23", "os_version": "10.0", "arch": "x86_64",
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
