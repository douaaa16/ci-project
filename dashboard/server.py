#!/usr/bin/env python3
"""Lightweight local web dashboard for the DevSecOps CI/CD Pentest Lab."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
HTML_PATH = Path(__file__).resolve().parent / "index.html"


def read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def redact(secret: str) -> str:
    if len(secret) <= 6:
        return "***"
    return f"{secret[:4]}...{secret[-2:]}"


def parse_trivy(path: Path):
    data = read_json(path, None)
    if not isinstance(data, dict):
        return None
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    crit = []
    high = []
    for result in data.get("Results") or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities") or []:
            sev = (v.get("Severity") or "").upper()
            if sev in counts:
                counts[sev] += 1
            if sev == "CRITICAL" and len(crit) < 12:
                crit.append(
                    {
                        "id": v.get("VulnerabilityID", ""),
                        "pkg": v.get("PkgName", ""),
                        "installed": v.get("InstalledVersion", ""),
                        "fixed": v.get("FixedVersion") or "—",
                        "severity": sev,
                        "target": target,
                    }
                )
            elif sev == "HIGH" and len(high) < 12:
                high.append(
                    {
                        "id": v.get("VulnerabilityID", ""),
                        "pkg": v.get("PkgName", ""),
                        "installed": v.get("InstalledVersion", ""),
                        "fixed": v.get("FixedVersion") or "—",
                        "severity": sev,
                        "target": target,
                    }
                )
    top = (crit + high)[:12]
    return {
        "counts": counts,
        "crit_high": counts["CRITICAL"] + counts["HIGH"],
        "total": sum(counts.values()),
        "top": top,
    }


def collect_phase(phase: str):
    base = EVIDENCE / phase
    gitleaks_raw = read_json(base / "gitleaks.json", None)
    semgrep_raw = read_json(base / "semgrep.json", None)
    trivy_fs = parse_trivy(base / "trivy-fs.json")
    trivy_img = parse_trivy(base / "trivy-image.json")
    checks = read_json(base / "checks" / "summary.json", None)
    posture = read_json(base / "posture.json", None)

    has_data = any(x is not None for x in (gitleaks_raw, semgrep_raw, trivy_fs, trivy_img, checks))

    secrets = []
    if isinstance(gitleaks_raw, list):
        for item in gitleaks_raw[:10]:
            secrets.append(
                {
                    "rule": item.get("RuleID", ""),
                    "file": item.get("File", ""),
                    "line": item.get("StartLine", 0),
                    "match": redact(str(item.get("Secret") or item.get("Match") or "")),
                }
            )

    sast = []
    if isinstance(semgrep_raw, dict):
        for item in (semgrep_raw.get("results") or [])[:15]:
            sast.append(
                {
                    "rule": item.get("check_id", "").split(".")[-1],
                    "file": Path(item.get("path", "")).name,
                    "line": (item.get("start") or {}).get("line", 0),
                    "severity": (item.get("extra") or {}).get("severity", "WARNING"),
                    "message": (item.get("extra") or {}).get("message", ""),
                }
            )

    return {
        "present": has_data,
        "secrets_count": len(gitleaks_raw) if isinstance(gitleaks_raw, list) else None,
        "secrets": secrets,
        "sast_count": len(semgrep_raw.get("results") or []) if isinstance(semgrep_raw, dict) else None,
        "sast": sast,
        "trivy_fs": trivy_fs,
        "trivy_img": trivy_img,
        "checks": checks or {},
        "posture": posture or {},
    }


def probe_http(url: str):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=0.4) as resp:
            return {"up": True, "status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"up": True, "status": exc.code}
    except Exception:
        return {"up": False, "status": 0}


def build_state(probe_services: bool = True):
    services = {}
    if probe_services:
        services = {
            "gitea": {**probe_http("http://127.0.0.1:3030/api/v1/version"), "url": "http://localhost:3030"},
            "jenkins": {**probe_http("http://127.0.0.1:8085/login"), "url": "http://localhost:8085"},
            "registry": {**probe_http("http://127.0.0.1:5050/v2/_catalog"), "url": "http://localhost:5050/v2/_catalog"},
        }
    return {
        "before": collect_phase("before"),
        "after": collect_phase("after"),
        "services": services,
    }


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/state":
            body = json.dumps(build_state()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path in ("/", "/index.html"):
            body = HTML_PATH.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_error(404)

    def log_message(self, format, *args):
        pass


def main():
    port = int(os.environ.get("DASHBOARD_PORT", "8090"))
    server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    print(f"[+] DevSecOps Demo Dashboard running at http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard stopped.")


if __name__ == "__main__":
    main()
