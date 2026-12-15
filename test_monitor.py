import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import monitor as m


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.cfg = json.loads((m.ROOT / "config.example.json").read_text(encoding="utf-8"))
        self.levels = self.cfg["thresholds"]

    def test_score_and_caps(self):
        self.assertEqual(m.risk(10, 8.8, 0.02417, self.levels), (87.6, "Критический"))
        self.assertEqual(m.risk(500, 10, 0.99, self.levels)[0], 100)
        self.assertEqual(m.risk(1, None, None, self.levels)[0], 5)

    def test_thresholds_are_inclusive(self):
        for count, expected in [(0, "Низкий"), (1, "Средний"), (4, "Высокий"), (8, "Критический")]:
            with self.subTest(count=count):
                self.assertEqual(m.risk(count, 10, 0, self.levels)[1], expected)

    @patch("monitor.requests.request")
    def test_sample(self, api):
        events = m.read_alerts(m.ROOT / self.cfg["log"])
        scores = m.get_scores(["CVE-2023-6548", "CVE-2023-6549"], self.cfg, True)
        rows = m.analyze(events, scores, self.levels)
        self.assertEqual(len(events), 33)
        self.assertEqual((rows[0]["src_ip"], rows[0]["alerts"]), ("192.0.2.14", 10))
        self.assertEqual(Counter(row["risk_level"] for row in rows),
                         {"Низкий": 2, "Средний": 2, "Высокий": 3, "Критический": 1})
        api.assert_not_called()

    def test_bad_lines_and_multiple_cves(self):
        alert = {"event_type": "alert", "src_ip": "192.0.2.5", "alert": {"metadata": {
            "cve": ["CVE_2023_6548", "CVE-2023-6548", "CVE-2023-6549"]}}}
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            log = Path(folder) / "eve.json"
            log.write_bytes(b'\xff\n{}\n' + json.dumps(alert).encode() + b'\n[broken')
            events = m.read_alerts(log)
        self.assertEqual(len(events), 1)
        rows = m.analyze(events, {"CVE-2023-6548": {"cvss": 8.8, "epss": None}}, self.levels)
        self.assertEqual([(r["cve"], r["alerts"]) for r in rows],
                         [("CVE-2023-6548", 1), ("CVE-2023-6549", 1)])
        self.assertIsNone(rows[1]["cvss"])

    def test_missing_log_keeps_cve_data(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            events = m.read_alerts(Path(folder) / "missing.json")
        rows = m.analyze(events, m.get_scores([], self.cfg, True), self.levels)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["src_ip"] is None and r["alerts"] == 0 for r in rows))

    @patch("monitor.requests.request")
    def test_live_values_take_priority(self, api):
        key = "CVE-2023-6548"
        self.cfg["vulners_api_key"] = "test"
        doc = {"id": "NVD:" + key, "cvss": {"score": 9.1}}
        record = {"cve": key, "epss": "0.01", "date": self.cfg["epss_date"]}
        vulners, first = Mock(), Mock()
        vulners.json.return_value = {"result": {"references": {"nvd": [doc]}}}
        first.json.return_value = {"data": [record]}
        api.side_effect = [vulners, first]
        values = m.get_scores([key], self.cfg, False)[key]
        self.assertEqual((values["cvss"], values["epss"]), (9.1, 0.01))
        self.assertEqual(api.call_args_list[0].kwargs["params"]["id"], key)

    @patch("monitor.requests.request")
    def test_failed_apis_preserve_local_data(self, api):
        key = "CVE-2023-6549"
        self.cfg["vulners_api_key"] = "test"
        for error in [requests.Timeout(), requests.ConnectionError(), Mock(status_code=429)]:
            with self.subTest(error=error), self.assertLogs(level="WARNING"):
                api.side_effect = [error, error]
                values = m.get_scores([key], self.cfg, False)[key]
                self.assertEqual((values["cvss"], values["epss"]), (8.2, 0.12392))

    @patch("monitor.requests.request")
    def test_responses_differ_and_demo_sends_nothing(self, api):
        row = {"src_ip": "192.0.2.14", "cve": None, "risk_score": 80}
        with self.assertLogs(level="INFO"):
            actions = [m.respond(dict(row, risk_level=level), self.cfg, False) for level in m.LEVELS]
        self.assertEqual(len(set(actions)), 4)
        self.assertIn("блокировки", actions[-1])
        self.assertNotIn("блокировки", actions[-2])
        api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
