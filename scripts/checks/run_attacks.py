#!/usr/bin/env python3
"""Purple-team attack & security control telemetry runner.

Runs CI/CD and runtime Flask app probes for a given phase ('before' or 'after'),
writes structured JSONL telemetry to evidence/<phase>/attacks/events.jsonl, and
maintains backward-compatible evidence/<phase>/checks/summary.json and text logs.
"""
import base64
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
EVIDENCE_DIR = ROOT_DIR / "evidence"

SENSITIVE_PATTERNS = [
    (re.compile(r"(Authorization:\s*(?:Basic|Bearer)\s+)[^\s\"']+", re.IGNORECASE), r"\1<REDACTED>"),
    (re.compile(r"(-u\s+['\"]?[^:\s'\"]+:)(?:[^'\"]+)"), r"\1<REDACTED>"),
    (re.compile(r"(AKIA[0-9A-Z]{4})[0-9A-Z]{6,}"), r"\1<REDACTED>"),
    (re.compile(r"(postgres://[^:\s]+:)[^@\s]+(@)"), r"\1<REDACTED>\2"),
]

SENSITIVE_LITERALS = (
    "dev123",
    "Dev#LeastPriv!2026",
    "admin123",
    "Adm1n#Hardened!2026",
    "LabAdmin2026!",
    "HardenedReg#2026",
    "SuperSecretLabPass2026",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_text(text: str) -> str:
    if not text:
        return ""
    out = str(text)
    for literal in SENSITIVE_LITERALS:
        out = out.replace(literal, "<REDACTED>")
    for pattern, repl in SENSITIVE_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def http_probe(url: str, auth: tuple[str, str] | None = None, timeout: float = 5.0) -> dict:
    headers = {"User-Agent": "DevSecOps-PurpleTeam-Probe/1.0"}
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_body = resp.read(2048).decode("utf-8", errors="replace")
            resp_headers = {
                k: redact_text(v)
                for k, v in resp.headers.items()
                if k.lower() not in ("set-cookie",)
            }
            return {
                "http_status": resp.status,
                "headers": resp_headers,
                "body_snippet": redact_text(raw_body[:600]),
            }
    except urllib.error.HTTPError as exc:
        try:
            raw_body = exc.read(2048).decode("utf-8", errors="replace")
        except Exception:
            raw_body = str(exc.reason)
        resp_headers = {
            k: redact_text(v)
            for k, v in (exc.headers.items() if exc.headers else [])
            if k.lower() not in ("set-cookie",)
        }
        return {
            "http_status": exc.code,
            "headers": resp_headers,
            "body_snippet": redact_text(raw_body[:600]),
        }
    except Exception as exc:
        return {
            "http_status": 0,
            "headers": {},
            "body_snippet": redact_text(f"Connection error: {exc}"),
        }


def fetch_container_logs(container: str, since_iso: str, tail: int = 12) -> dict:
    if not container:
        return {"container": "", "excerpt": ""}
    try:
        proc = subprocess.run(
            ["docker", "logs", "--since", since_iso, "--tail", str(tail), container],
            capture_output=True,
            text=True,
            timeout=5,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if not combined:
            proc2 = subprocess.run(
                ["docker", "logs", "--tail", "6", container],
                capture_output=True,
                text=True,
                timeout=5,
            )
            combined = (proc2.stdout + "\n" + proc2.stderr).strip()
        lines = [ln for ln in combined.splitlines() if ln.strip()][-tail:]
        excerpt = redact_text("\n".join(lines)[:900]) if lines else "(no recent container log lines)"
        return {"container": container, "excerpt": excerpt}
    except Exception as exc:
        return {"container": container, "excerpt": f"(unable to collect container logs: {exc})"}


def container_running(container: str) -> bool:
    try:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.returncode == 0 and proc.stdout.strip() == "true"
    except Exception:
        return False


def check_secrets(phase: str, branch: str, evidence_dir: Path) -> dict:
    ts = utc_now()
    gitleaks_file = evidence_dir / phase / "gitleaks.json"
    leaks_count = None
    sample_rules = []
    if not gitleaks_file.exists() or gitleaks_file.stat().st_size == 0:
        verdict = "ERROR"
        detail = f"Missing {gitleaks_file} (run 'make audit-{phase}' first)"
        body = detail
    else:
        try:
            data = json.loads(gitleaks_file.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise ValueError("Expected JSON list")
            leaks_count = len(data)
            for item in data[:5]:
                sample_rules.append(
                    f"{item.get('RuleID', 'secret')} in {item.get('File', '?')}:{item.get('StartLine', 0)}"
                )
            if leaks_count > 0:
                verdict = "VULNERABLE"
                detail = f"{leaks_count} secret(s) exposed in branch {branch}"
            else:
                verdict = "BLOCKED"
                detail = f"0 secrets detected in branch {branch}"
            body = json.dumps({"branch": branch, "findings": leaks_count, "samples": sample_rules})
        except Exception as exc:
            verdict = "ERROR"
            detail = f"Invalid JSON in {gitleaks_file}: {exc}"
            body = detail

    return {
        "timestamp": ts,
        "phase": phase,
        "scenario_id": "CICD-01",
        "key": "secrets_exposure",
        "title": "Hardcoded Secrets Exposed in Git Repository",
        "category": "cicd",
        "owasp": ["CICD-SEC-6"],
        "mitre_attack": [
            {"id": "T1552.001", "tactic": "Credential Access", "name": "Credentials In Files"}
        ],
        "target": f"http://localhost:3030/labadmin/flask-shop.git (branch: {branch})",
        "request": {
            "method": "SCAN",
            "command": f"gitleaks detect --source=repo:{branch} --report-format=json",
            "payload": f"branch={branch}",
        },
        "response": {
            "http_status": 200 if leaks_count is not None else 0,
            "headers": {"X-Scanner": "gitleaks"},
            "body_snippet": redact_text(body[:600]),
        },
        "container_logs": fetch_container_logs("lab-gitea", ts, tail=6),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Exposed cloud/DB credentials in Git history allow direct lateral movement to production databases and cloud APIs.",
        "defensive_control": "Pre-commit and CI Quality Gate 1 (Gitleaks --exit-code 1) plus orphan branch scrubbing removing .env.bak.",
    }


def check_jenkins_rbac(phase: str, dev_pass: str, jenkins_ctn: str, base_url: str = "http://localhost:8085") -> dict:
    since = utc_now()
    url = f"{base_url}/scriptText"
    resp = http_probe(url, auth=("dev-user", dev_pass))
    code = resp["http_status"]
    if code in (200, 405):
        verdict = "VULNERABLE"
        detail = f"dev-user can reach Script Console endpoint (HTTP {code})"
    elif code == 403:
        verdict = "BLOCKED"
        detail = f"dev-user denied Script Console access (HTTP {code})"
    elif code == 401:
        verdict = "ERROR"
        detail = "Authentication failed for dev-user on /scriptText (HTTP 401 — check active profile/credentials)"
    else:
        verdict = "ERROR"
        detail = f"Unexpected Jenkins response on /scriptText (HTTP {code})"

    return {
        "timestamp": since,
        "phase": phase,
        "scenario_id": "CICD-02",
        "key": "rbac_script_console",
        "title": "Jenkins Script Console RBAC Abuse",
        "category": "cicd",
        "owasp": ["CICD-SEC-1", "CICD-SEC-2"],
        "mitre_attack": [
            {"id": "T1078", "tactic": "Privilege Escalation", "name": "Valid Accounts"},
            {"id": "T1059", "tactic": "Execution", "name": "Command and Scripting Interpreter"},
        ],
        "target": url,
        "request": {
            "method": "GET",
            "command": f"curl -i -u 'dev-user:<REDACTED>' {url}",
            "payload": "endpoint=/scriptText",
        },
        "response": resp,
        "container_logs": fetch_container_logs(jenkins_ctn, since),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Any authenticated developer can execute arbitrary Groovy on the Jenkins controller, stealing secrets and hijacking all pipelines.",
        "defensive_control": "Least-privilege AuthorizationStrategy in infra/jenkins/init-hardened.groovy restricting dev-user to READ/BUILD/WORKSPACE (denies Overall/RunScripts).",
    }


def check_docker_sock(phase: str, jenkins_ctn: str) -> dict:
    since = utc_now()
    if not container_running(jenkins_ctn):
        verdict = "ERROR"
        detail = f"Container {jenkins_ctn} is not running"
        body = detail
        status = 0
    else:
        proc = subprocess.run(
            ["docker", "exec", jenkins_ctn, "sh", "-c", "ls -la /var/run/docker.sock 2>&1 || true"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        test_sock = subprocess.run(
            ["docker", "exec", jenkins_ctn, "test", "-S", "/var/run/docker.sock"],
            capture_output=True,
            timeout=5,
        )
        if test_sock.returncode == 0:
            verdict = "VULNERABLE"
            detail = f"/var/run/docker.sock is mounted and accessible inside {jenkins_ctn}"
            status = 200
        else:
            verdict = "BLOCKED"
            detail = f"/var/run/docker.sock is NOT mounted in {jenkins_ctn} (isolated non-root container)"
            status = 403
        body = (proc.stdout + proc.stderr).strip() or detail

    return {
        "timestamp": since,
        "phase": phase,
        "scenario_id": "CICD-03",
        "key": "docker_sock_isolation",
        "title": "Host Docker Socket Escape from CI Controller",
        "category": "cicd",
        "owasp": ["CICD-SEC-7"],
        "mitre_attack": [
            {"id": "T1611", "tactic": "Privilege Escalation", "name": "Escape to Host"}
        ],
        "target": f"docker://{jenkins_ctn}/var/run/docker.sock",
        "request": {
            "method": "EXEC",
            "command": f"docker exec {jenkins_ctn} test -S /var/run/docker.sock",
            "payload": "/var/run/docker.sock",
        },
        "response": {
            "http_status": status,
            "headers": {"X-Container": jenkins_ctn},
            "body_snippet": redact_text(body[:600]),
        },
        "container_logs": fetch_container_logs(jenkins_ctn, since, tail=6),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Full Docker host takeover: mounting host `/` into a privileged container grants root access to the underlying host.",
        "defensive_control": "Removed /var/run/docker.sock bind mount, enforced non-root UID 1000:1000, cap_drop: ALL, and no-new-privileges in docker-compose.yml.",
    }


def check_registry_auth(phase: str, registry_ctn: str, base_url: str = "http://localhost:5050") -> dict:
    since = utc_now()
    url = f"{base_url}/v2/_catalog"
    resp = http_probe(url)
    code = resp["http_status"]
    if code == 200:
        verdict = "VULNERABLE"
        detail = f"Anonymous access allowed on local Docker Registry (HTTP {code})"
    elif code in (401, 403):
        verdict = "BLOCKED"
        detail = f"Authentication enforced on local Docker Registry (HTTP {code})"
    else:
        verdict = "ERROR"
        detail = f"Unexpected Registry response on /v2/_catalog (HTTP {code})"

    return {
        "timestamp": since,
        "phase": phase,
        "scenario_id": "CICD-04",
        "key": "registry_auth",
        "title": "Anonymous Docker Registry Read/Push Access",
        "category": "cicd",
        "owasp": ["CICD-SEC-9"],
        "mitre_attack": [
            {"id": "T1525", "tactic": "Persistence", "name": "Implant Internal Image"}
        ],
        "target": url,
        "request": {
            "method": "GET",
            "command": f"curl -i {url}",
            "payload": "/v2/_catalog",
        },
        "response": resp,
        "container_logs": fetch_container_logs(registry_ctn, since),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Unauthenticated attackers can enumerate internal images and overwrite production tags with trojanized containers.",
        "defensive_control": "Enforced htpasswd basic authentication (REGISTRY_AUTH=htpasswd) on registry-hardened in docker-compose.yml.",
    }


def check_app_sqli(phase: str, app_ctn: str, base_url: str = "http://localhost:5001") -> dict:
    since = utc_now()
    payload = "' OR '1'='1"
    encoded = urllib.parse.quote(payload, safe="")
    url = f"{base_url}/search?q={encoded}"
    resp = http_probe(url)
    code = resp["http_status"]
    rows = None
    if code == 200:
        try:
            parsed = json.loads(resp["body_snippet"])
            rows = parsed.get("results")
        except Exception:
            rows = None

    if code == 200 and isinstance(rows, list) and len(rows) > 0:
        verdict = "VULNERABLE"
        detail = f"SQL injection bypassed filter and dumped {len(rows)} product row(s) (HTTP 200)"
    elif code == 200 and isinstance(rows, list) and len(rows) == 0:
        verdict = "BLOCKED"
        detail = "Parameterized SQL query treated payload as literal string (0 rows returned, HTTP 200)"
    else:
        verdict = "ERROR"
        detail = f"Unexpected Flask /search response (HTTP {code})"

    return {
        "timestamp": since,
        "phase": phase,
        "scenario_id": "APP-01",
        "key": "app_sqli",
        "title": "Flask /search SQL Injection",
        "category": "app",
        "owasp": ["A03:2021"],
        "mitre_attack": [
            {"id": "T1190", "tactic": "Initial Access", "name": "Exploit Public-Facing Application"}
        ],
        "target": url,
        "request": {
            "method": "GET",
            "command": f"curl -i '{url}'",
            "payload": payload,
        },
        "response": resp,
        "container_logs": fetch_container_logs(app_ctn, since),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Full SQLite database exfiltration (all tables/rows via UNION/boolean injection) and schema disclosure.",
        "defensive_control": "Parameterized SQLite query with `?` placeholder and input length cap (`q[:64]`) in app/hardened/app.py.",
    }


def check_app_cmdi(phase: str, app_ctn: str, base_url: str = "http://localhost:5001") -> dict:
    since = utc_now()
    payload = "127.0.0.1;id"
    encoded = urllib.parse.quote(payload, safe="")
    url = f"{base_url}/ping?host={encoded}"
    resp = http_probe(url)
    code = resp["http_status"]
    body = resp["body_snippet"]

    if code == 200 and "uid=" in body:
        verdict = "VULNERABLE"
        detail = "OS command injection executed `id` via /ping (uid= observed in HTTP 200 response)"
    elif code == 400 and "Invalid IP" in body:
        verdict = "BLOCKED"
        detail = "Strict IP parser rejected command-injection metacharacters (HTTP 400)"
    else:
        verdict = "ERROR"
        detail = f"Unexpected Flask /ping CMDi response (HTTP {code})"

    return {
        "timestamp": since,
        "phase": phase,
        "scenario_id": "APP-02",
        "key": "app_cmdi",
        "title": "Flask /ping OS Command Injection",
        "category": "app",
        "owasp": ["A03:2021"],
        "mitre_attack": [
            {"id": "T1059.004", "tactic": "Execution", "name": "Unix Shell"}
        ],
        "target": url,
        "request": {
            "method": "GET",
            "command": f"curl -i '{url}'",
            "payload": payload,
        },
        "response": resp,
        "container_logs": fetch_container_logs(app_ctn, since),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Arbitrary Remote Code Execution as root inside the vulnerable container; immediate pivot onto devsecops-net.",
        "defensive_control": "Removed subprocess shell=True; replaced with ipaddress.ip_address() validation and socket.create_connection() in app/hardened/app.py.",
    }


def check_app_ssrf(phase: str, app_ctn: str, base_url: str = "http://localhost:5001") -> dict:
    since = utc_now()
    payload = "169.254.169.254"
    url = f"{base_url}/ping?host={payload}"
    resp = http_probe(url, timeout=12.0)
    code = resp["http_status"]
    body = resp["body_snippet"]

    if code == 400 and "loopback" in body.lower():
        verdict = "BLOCKED"
        detail = "Non-loopback IP rejected before outbound network call (HTTP 400)"
    elif code in (200, 500) or (code == 0 and "timed out" in body.lower()):
        verdict = "VULNERABLE"
        detail = (
            f"Non-loopback metadata IP accepted without validation "
            f"(HTTP {code} — outbound ping attempted)"
        )
    else:
        verdict = "ERROR"
        detail = f"Unexpected Flask /ping SSRF response (HTTP {code})"

    return {
        "timestamp": since,
        "phase": phase,
        "scenario_id": "APP-03",
        "key": "app_ssrf",
        "title": "Flask /ping Non-Loopback / SSRF Probe",
        "category": "app",
        "owasp": ["A10:2021"],
        "mitre_attack": [
            {"id": "T1552.005", "tactic": "Discovery", "name": "Cloud Instance Metadata API"}
        ],
        "target": url,
        "request": {
            "method": "GET",
            "command": f"curl -i '{url}'",
            "payload": payload,
        },
        "response": resp,
        "container_logs": fetch_container_logs(app_ctn, since),
        "verdict": verdict,
        "detail": detail,
        "blast_radius": "Internal network reconnaissance and cloud metadata service (169.254.169.254) probing from inside the container.",
        "defensive_control": "Loopback-only guard (`if not ip.is_loopback: return 400`) in app/hardened/app.py.",
    }


def run_phase(phase: str, evidence_dir: Path = EVIDENCE_DIR) -> tuple[list[dict], dict, int]:
    if phase == "before":
        dev_pass = "dev123"
        jenkins_ctn = "lab-jenkins-vuln"
        registry_ctn = "lab-registry-vuln"
        app_ctn = "lab-app-vuln"
        branch = "main"
    elif phase == "after":
        dev_pass = "Dev#LeastPriv!2026"
        jenkins_ctn = "lab-jenkins-hardened"
        registry_ctn = "lab-registry-hardened"
        app_ctn = "lab-app-hardened"
        branch = "hardened"
    else:
        raise SystemExit(f"[!] Invalid phase '{phase}' (expected 'before' or 'after')")

    checks_dir = evidence_dir / phase / "checks"
    attacks_dir = evidence_dir / phase / "attacks"
    checks_dir.mkdir(parents=True, exist_ok=True)
    attacks_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== [SECURITY CONTROL & ATTACK TELEMETRY: {phase}] ===")
    events = [
        check_secrets(phase, branch, evidence_dir),
        check_jenkins_rbac(phase, dev_pass, jenkins_ctn),
        check_docker_sock(phase, jenkins_ctn),
        check_registry_auth(phase, registry_ctn),
        check_app_sqli(phase, app_ctn),
        check_app_cmdi(phase, app_ctn),
        check_app_ssrf(phase, app_ctn),
    ]

    txt_names = [
        "01_secrets.txt",
        "02_rbac.txt",
        "03_isolation.txt",
        "04_registry.txt",
        "05_sqli.txt",
        "06_cmdi.txt",
        "07_ssrf.txt",
    ]
    exit_code = 0
    summary = {"phase": phase}
    for idx, ev in enumerate(events):
        line = f"[{ev['scenario_id']} - {ev['title']}] {ev['verdict']}: {ev['detail']}"
        print(line)
        (checks_dir / txt_names[idx]).write_text(line + "\n", encoding="utf-8")
        summary[ev["key"]] = ev["verdict"]
        if ev["verdict"] == "ERROR":
            exit_code = 1

    (checks_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    events_path = attacks_dir / "events.jsonl"
    events_path.write_text(
        "\n".join(json.dumps(ev, ensure_ascii=False) for ev in events) + "\n",
        encoding="utf-8",
    )
    print(f"[+] Control verification saved to {checks_dir / 'summary.json'}")
    print(f"[+] Structured JSONL telemetry saved to {events_path}")
    return events, summary, exit_code


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) > 1 else "before"
    _, _, exit_code = run_phase(phase)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
