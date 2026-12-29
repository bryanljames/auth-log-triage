import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auth_log_triage import detect_bursts, parse_auth_log


class TestAuthLogTriage(unittest.TestCase):
    def test_sample_fixture_flags_bruteforce_ip(self):
        fixture = Path(__file__).parent / "fixtures" / "sample_auth.log"
        events = parse_auth_log(fixture, year=2026)
        findings = detect_bursts(events, threshold=5, window_minutes=5)

        self.assertEqual(len(events), 8)
        self.assertEqual(len(findings), 2)

        by_ip = {f["ip"]: f for f in findings}
        self.assertTrue(by_ip["192.0.2.10"]["flagged"])
        self.assertEqual(by_ip["192.0.2.10"]["max_in_window"], 6)
        self.assertFalse(by_ip["198.51.100.25"]["flagged"])
        self.assertEqual(by_ip["198.51.100.25"]["max_in_window"], 2)


if __name__ == "__main__":
    unittest.main()
