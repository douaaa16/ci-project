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
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/playbooks", timeout=2) as r:
                    self.assertEqual(r.status, 200)
                    pbs = json.loads(r.read())
                    self.assertIn("CICD-02", pbs)
                    self.assertIn("APP-02", pbs)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/diffs", timeout=2) as r:
                    self.assertEqual(r.status, 200)
                    diffs = json.loads(r.read())
                    self.assertIn("app_py", diffs)
                    self.assertIn("dockerfile", diffs)
                    self.assertTrue(diffs["app_py"]["diff"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_findings_endpoint_no_truncation_and_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "before").mkdir()
            vulns = [
                {
                    "VulnerabilityID": f"CVE-2026-{i:04d}",
                    "Severity": "HIGH" if i % 2 == 0 else "CRITICAL",
                    "PkgName": f"pkg-{i}",
                    "InstalledVersion": "1.0.0",
                    "FixedVersion": "1.0.1" if i < 20 else "",
                    "Title": f"Sample vuln {i}",
                }
                for i in range(30)
            ]
            (ev / "before" / "trivy-image.json").write_text(
                json.dumps({"Results": [{"Target": "img", "Vulnerabilities": vulns}]}),
                encoding="utf-8",
            )
            fake_secret = "SYNTH" + "-TOKEN-" + "1234567890"
            (ev / "before" / "gitleaks.json").write_text(
                json.dumps([{"RuleID": f"rule-{i}", "File": ".env", "StartLine": i, "Secret": fake_secret} for i in range(15)]),
                encoding="utf-8",
            )
            with mock.patch.object(self.mod, "EVIDENCE", ev):
                all_res = self.mod.query_findings(phase="before")
                self.assertEqual(all_res["total"], 45)
                self.assertEqual(len(all_res["items"]), 45)

                fixable_img = self.mod.query_findings(phase="before", scanner="trivy-image", fixable="true")
                self.assertEqual(fixable_img["filtered"], 20)

                unfixable_img = self.mod.query_findings(phase="before", scanner="trivy-image", fixable="false")
                self.assertEqual(unfixable_img["filtered"], 10)

                crit_only = self.mod.query_findings(phase="before", scanner="trivy-image", severities=["CRITICAL"])
                self.assertEqual(crit_only["filtered"], 15)

                searched = self.mod.query_findings(phase="before", q="pkg-0")
                self.assertEqual(searched["filtered"], 1)

    def test_attacks_endpoint_parses_jsonl_and_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            atk_dir = ev / "before" / "attacks"
            atk_dir.mkdir(parents=True)
            events = [
                {
                    "scenario_id": "CICD-02",
                    "phase": "before",
                    "category": "cicd",
                    "verdict": "VULNERABLE",
                    "mitre_attack": [{"id": "T1078", "tactic": "Privilege Escalation", "name": "Valid Accounts"}],
                },
                {
                    "scenario_id": "APP-02",
                    "phase": "before",
                    "category": "app",
                    "verdict": "VULNERABLE",
                    "mitre_attack": [{"id": "T1059.004", "tactic": "Execution", "name": "Unix Shell"}],
                },
            ]
            (atk_dir / "events.jsonl").write_text(
                "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8"
            )
            with mock.patch.object(self.mod, "EVIDENCE", ev):
                res_all = self.mod.query_attacks(phase="before")
                self.assertEqual(res_all["total"], 2)
                self.assertEqual(res_all["tactics"], ["Execution", "Privilege Escalation"])

                res_app = self.mod.query_attacks(phase="before", category="app", tactic="Execution")
                self.assertEqual(res_app["filtered"], 1)
                self.assertEqual(res_app["events"][0]["scenario_id"], "APP-02")


class TestAttackRunner(unittest.TestCase):
    def setUp(self):
        self.mod = load_module("run_attacks", ROOT / "scripts" / "checks" / "run_attacks.py")

    def test_redact_text_scrubs_credentials(self):
        fake_aws = "AKIA" + "IOSFODNN7" + "LABFAKE"
        raw = f"curl -u dev-user:dev123 -H 'Authorization: Basic ZGV2OnBhc3M=' {fake_aws} postgres://admin:SuperSecretLabPass2026@db/shop"
        red = self.mod.redact_text(raw)
        self.assertNotIn("dev123", red)
        self.assertNotIn("ZGV2OnBhc3M=", red)
        self.assertNotIn("LABFAKE", red)
        self.assertNotIn("SuperSecretLabPass2026", red)
        self.assertIn("<REDACTED>", red)

    def test_app_probes_verdicts(self):
        with mock.patch.object(self.mod, "fetch_container_logs", return_value={"container": "c", "excerpt": "ok"}):
            with mock.patch.object(
                self.mod,
                "http_probe",
                return_value={"http_status": 200, "headers": {}, "body_snippet": '{"results": [[1, "Laptop", 999.99]]}'},
            ):
                ev = self.mod.check_app_sqli("before", "lab-app-vuln")
                self.assertEqual(ev["verdict"], "VULNERABLE")
                self.assertEqual(ev["scenario_id"], "APP-01")

            with mock.patch.object(
                self.mod,
                "http_probe",
                return_value={"http_status": 200, "headers": {}, "body_snippet": '{"results": []}'},
            ):
                ev = self.mod.check_app_sqli("after", "lab-app-hardened")
                self.assertEqual(ev["verdict"], "BLOCKED")

            with mock.patch.object(
                self.mod,
                "http_probe",
                return_value={"http_status": 200, "headers": {}, "body_snippet": '{"output": "uid=0(root)"}'},
            ):
                ev = self.mod.check_app_cmdi("before", "lab-app-vuln")
                self.assertEqual(ev["verdict"], "VULNERABLE")

            with mock.patch.object(
                self.mod,
                "http_probe",
                return_value={"http_status": 400, "headers": {}, "body_snippet": '{"error": "Invalid IP address"}'},
            ):
                ev = self.mod.check_app_cmdi("after", "lab-app-hardened")
                self.assertEqual(ev["verdict"], "BLOCKED")

            with mock.patch.object(
                self.mod,
                "http_probe",
                return_value={"http_status": 400, "headers": {}, "body_snippet": '{"error": "Only loopback IP addresses are allowed"}'},
            ):
                ev = self.mod.check_app_ssrf("after", "lab-app-hardened")
                self.assertEqual(ev["verdict"], "BLOCKED")


class TestMcpDemoPresenter(unittest.TestCase):
    def setUp(self):
        self.mod = load_module("mcp_demo_presenter", ROOT / "scripts" / "mcp_demo_presenter.py")

    def test_demo_steps_and_eval_script(self):
        self.assertEqual(len(self.mod.DEMO_STEPS), 7)
        for idx, step in enumerate(self.mod.DEMO_STEPS, start=1):
            self.assertEqual(step["id"], idx)
            self.assertTrue(step["title"])
            self.assertTrue(step["function_summary"])
            self.assertTrue(step["pitch"])
            js = self.mod.build_demo_eval_script(step)
            self.assertIn("window.__demoGo", js)

    def test_list_cli_exits_zero(self):
        self.assertEqual(self.mod.main(["--list"]), 0)

    def test_extract_page_id_parses_mcp_output(self):
        sample = {
            "content": [
                {"type": "text", "text": "## Pages\n0: about:blank\n2: http://127.0.0.1:8090/ [selected]"}
            ]
        }
        self.assertEqual(self.mod.extract_page_id(sample, "http://127.0.0.1:8090/"), 2)

    def test_call_tool_raises_on_mcp_is_error(self):
        client = self.mod.McpStdioClient(["true"])
        with mock.patch.object(
            client,
            "request",
            return_value={"isError": True, "content": [{"type": "text", "text": "Missing pageId"}]},
        ):
            with self.assertRaises(RuntimeError):
                client.call_tool("evaluate_script", {"function": "() => 1"})


if __name__ == "__main__":
    unittest.main()
