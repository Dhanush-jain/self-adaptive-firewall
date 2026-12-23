"""Offline unit tests: fake reputation API, no packet transmission or nft changes."""
import unittest
from urllib.error import HTTPError
from cti.abuseipdb import CTIService, enrich_sources, corroborated_risk, parse_allowlist
from detection.risk_engine import calculate_risk
from firewall.decision_engine import make_firewall_decision

# These ordinary public IP strings are used only with an injected fake fetcher.
PUBLIC = "8.8.8.8"
def candidate(ip=PUBLIC, risk=40):
    return {"source_ip": ip, "risk_score": risk, "reasons": ["Local indicator"]}

class CTITests(unittest.TestCase):
    def test_cti_combined_risk(self):
        calls = []
        def fake(ip, key):
            calls.append(ip)
            return {"score": 96, "reports": 5}
        service = CTIService(key="TEST_ONLY", fetcher=fake)
        rows = enrich_sources([candidate()], service)
        self.assertEqual(rows[0]["risk_score"], 40)
        service.queue.join()
        rows = enrich_sources([candidate()], service)
        self.assertEqual(rows[0]["risk_score"], 65)
        self.assertEqual(rows[0]["local_risk"], 40)
        self.assertEqual(len(calls), 1)
        risk = calculate_risk({"status":"NORMAL"}, {"risk_score":40,"attack_type":"Unknown"},
                              corroborated_risk(rows))
        self.assertEqual(risk, {"risk_score":65, "severity":"HIGH"})
        self.assertEqual(make_firewall_decision(risk, {"attack_type":"Unknown"})["action"], "BLOCK")

    def test_private_and_protected_addresses(self):
        def forbidden(*args):
            raise AssertionError("No request expected")
        service = CTIService(key="TEST_ONLY", fetcher=forbidden)
        protected = parse_allowlist(PUBLIC)
        rows = enrich_sources([candidate("10.10.1.2"), candidate(PUBLIC)],service,protected)
        self.assertEqual([r["cti"]["status"] for r in rows], ["not-public-ip","protected"])
        self.assertEqual(service.status()["requests_today"], 0)

    def test_disabled_preserves_risk(self):
        service = CTIService(key="")
        self.assertEqual(enrich_sources([candidate()], service)[0]["risk_score"], 40)

    def test_rate_limit_and_failure(self):
        def failed(*args):
            raise HTTPError("https://example.invalid",429,"Test",None,None)
        service = CTIService(key="TEST_ONLY",fetcher=failed)
        service.lookup(PUBLIC)
        service.queue.join()
        self.assertEqual(service.status()["state"],"backoff")
        self.assertIsNone(service.lookup(PUBLIC)["score"])
        self.assertEqual(service.status()["requests_today"], 1)
        self.assertEqual(service.status()["last_error"], "HTTP 429")

    def test_low_confidence_no_boost_and_budget(self):
        service = CTIService(key="TEST_ONLY",fetcher=lambda *_:{"score":20,"reports":8},daily_limit=1)
        service.lookup(PUBLIC)
        service.queue.join()
        self.assertEqual(enrich_sources([candidate()],service)[0]["risk_score"],40)
        self.assertEqual(service.lookup("1.1.1.1")["status"],"daily-budget")

    def test_single_report_no_boost(self):
        service = CTIService(key="TEST_ONLY",fetcher=lambda *_:{"score":100,"reports":1})
        service.lookup(PUBLIC)
        service.queue.join()
        self.assertEqual(enrich_sources([candidate()],service)[0]["risk_score"],40)


class DashboardTelemetryTest(unittest.TestCase):
    def test_cti_json_and_simulation_status(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from detection import dashboard_logger as logger
        service = CTIService(key="TEST_ONLY", fetcher=lambda *_: {"score":96,"reports":5})
        service.lookup(PUBLIC)
        service.queue.join()
        sources = enrich_sources([candidate()],service)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            with patch.object(logger,"DASHBOARD_DIR",path), patch.object(logger,"STATS_FILE",path/"stats.json"), patch.object(logger,"REAL_ENFORCEMENT",False):
                logger.update_dashboard("NORMAL",0.1,{"attack_type":"Unknown"},
                    {"risk_score":65,"severity":"HIGH"},
                    {"action":"BLOCK","source_risk":65,"source_local_risk":40,"source_cti":sources[0]["cti"]},
                    PUBLIC,None,cti_status=service.status(),cti_sources=sources)
                payload = json.loads((path/"stats.json").read_text())
                self.assertEqual(payload["cti"]["sources"][0]["combined_risk"],65)
                self.assertEqual(payload["latest_event"]["execution"],"Simulation — not enforced")
                self.assertNotIn("TEST_ONLY",json.dumps(payload))

if __name__ == "__main__":
    unittest.main()
