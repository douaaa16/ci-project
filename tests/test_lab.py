import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestHardenedApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "shop.db")
        self.env_patch = mock.patch.dict(os.environ, {"DB_PATH": self.db_path})
        self.env_patch.start()
        self.mod = load_module("hardened_app", ROOT / "app" / "hardened" / "app.py")
        self.client = self.mod.app.test_client()

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_health(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {"status": "ok", "mode": "hardened"})

    def test_search_works_on_import_and_blocks_sqli(self):
        ok = self.client.get("/search?q=Laptop")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(len(ok.get_json()["results"]), 1)

        sqli = self.client.get("/search?q=' OR '1'='1")
        self.assertEqual(sqli.status_code, 200)
        self.assertEqual(sqli.get_json()["results"], [])

    def test_ping_rejects_injection_and_handles_network_errors(self):
        bad = self.client.get("/ping?host=127.0.0.1;id")
        self.assertEqual(bad.status_code, 400)

        for non_loopback in ("169.254.169.254", "10.0.0.1"):
            ssrf = self.client.get(f"/ping?host={non_loopback}")
            self.assertEqual(ssrf.status_code, 400)

        with mock.patch.object(
            self.mod.socket, "create_connection", side_effect=OSError("refused")
        ):
            missing = self.client.get("/ping?host=127.0.0.1")
            self.assertEqual(missing.status_code, 502)

        with mock.patch.object(
            self.mod.socket, "create_connection", side_effect=TimeoutError
        ):
            timeout = self.client.get("/ping?host=127.0.0.1")
            self.assertEqual(timeout.status_code, 504)


class TestCompareScript(unittest.TestCase):
    def setUp(self):
        self.mod = load_module("compare_script", ROOT / "scripts" / "compare.py")

    def test_load_json_fails_on_missing_or_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            with self.assertRaises(SystemExit):
                self.mod.load_json(missing)

            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(SystemExit):
                self.mod.load_json(bad)

    def test_count_trivy(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "trivy.json"
            report.write_text(
                json.dumps(
                    {
                        "Results": [
                            {
                                "Vulnerabilities": [
                                    {"Severity": "CRITICAL"},
                                    {"Severity": "HIGH"},
                                    {"Severity": "LOW"},
                                    {"Severity": "UNKNOWN"},
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            counts = self.mod.count_trivy(report)
            self.assertEqual(
                counts, {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "UNKNOWN": 1}
            )


class TestDashboardServer(unittest.TestCase):
    def setUp(self):
        self.mod = load_module("dashboard_server", ROOT / "dashboard" / "server.py")

    def test_redact_hides_secret_middle(self):
        self.assertEqual(self.mod.redact("sample-token-value-99"), "samp...99")
        self.assertEqual(self.mod.redact("short"), "***")

    def test_build_state_handles_missing_and_present_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "after").mkdir()
            (ev / "after" / "gitleaks.json").write_text("[]", encoding="utf-8")
            with mock.patch.object(self.mod, "EVIDENCE", ev):
                state = self.mod.build_state(probe_services=False)
            self.assertFalse(state["before"]["present"])
            self.assertTrue(state["after"]["present"])
            self.assertEqual(state["after"]["secrets_count"], 0)

    def test_parse_trivy_sorts_critical_first_and_counts_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "trivy.json"
            vulns = [{"VulnerabilityID": f"CVE-HIGH-{i}", "Severity": "HIGH"} for i in range(12)]
            vulns.append({"VulnerabilityID": "CVE-CRIT-1", "Severity": "CRITICAL"})
            vulns.append({"VulnerabilityID": "CVE-UNK-1", "Severity": "UNKNOWN"})
            report.write_text(
                json.dumps({"Results": [{"Target": "img", "Vulnerabilities": vulns}]}),
                encoding="utf-8",
            )
            parsed = self.mod.parse_trivy(report)
            self.assertEqual(parsed["top"][0]["id"], "CVE-CRIT-1")
            self.assertEqual(len(parsed["top"]), 12)
            self.assertEqual(parsed["counts"]["UNKNOWN"], 1)
            self.assertEqual(parsed["total"], 14)

    def test_handler_accepts_query_strings(self):
        import threading
        import urllib.request

        srv = self.mod.ThreadingHTTPServer(("127.0.0.1", 0), self.mod.DashboardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            with mock.patch.object(self.mod, "build_state", return_value={"ok": True}):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state?t=123", timeout=2) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(json.loads(r.read()), {"ok": True})
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/?demo=1", timeout=2) as r:
                    self.assertEqual(r.status, 200)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
