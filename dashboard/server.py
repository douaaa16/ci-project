#!/usr/bin/env python3
"""Purple-Team Defensive Analysis Workbench backend for the DevSecOps CI/CD Lab."""
import difflib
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

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

SEMGREP_SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

PLAYBOOKS = {
    "CICD-01": {
        "id": "CICD-01",
        "title": "Secrets codés en dur exposés dans le dépôt Git",
        "kill_chain_stage": "Accès initial / Accès aux identifiants",
        "owasp": ["CICD-SEC-6"],
        "mitre_attack": ["T1552.001"],
        "why_it_matters": (
            "Les clés cloud statiques (AWS AKIA...) et les chaînes de connexion BDD commitées dans l'historique Git "
            "restent extractibles par tout développeur ou runner CI compromis, permettant un mouvement latéral direct "
            "vers les bases de données et comptes cloud."
        ),
        "log_signature": r"(AKIA[0-9A-Z]{16}|postgres://[^:\s]+:[^@\s]+@|\.env\.bak)",
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: Hardcoded Cloud or Database Secret Committed to Git\n"
            "status: stable\n"
            "logsource:\n"
            "  product: gitleaks\n"
            "  service: ci-scanner\n"
            "detection:\n"
            "  selection:\n"
            "    RuleID|contains:\n"
            "      - 'aws-access-token'\n"
            "      - 'generic-api-key'\n"
            "      - 'postgres'\n"
            "  condition: selection\n"
            "level: critical"
        ),
        "diff_key": "jenkinsfile",
    },
    "CICD-02": {
        "id": "CICD-02",
        "title": "Abus RBAC sur la Script Console Jenkins (/scriptText)",
        "kill_chain_stage": "Élévation de privilèges / Exécution",
        "owasp": ["CICD-SEC-1", "CICD-SEC-2"],
        "mitre_attack": ["T1078", "T1059"],
        "why_it_matters": (
            "FullControlOnceLoggedInAuthorizationStrategy accorde Overall/RunScripts à tout utilisateur connecté. "
            "Un compte développeur compromis peut exécuter du Groovy arbitraire sur le contrôleur Jenkins, "
            "déchiffrer tous les secrets stockés et détourner les pipelines."
        ),
        "log_signature": r'(POST|GET)\s+/script(Text)?\s+HTTP/1\.[01]"\s+(200|405)',
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: Non-Admin Access to Jenkins Groovy Script Console\n"
            "status: stable\n"
            "logsource:\n"
            "  product: jenkins\n"
            "  service: audit\n"
            "detection:\n"
            "  selection:\n"
            "    cs-uri-stem|startswith:\n"
            "      - '/script'\n"
            "      - '/scriptText'\n"
            "    sc-status:\n"
            "      - 200\n"
            "      - 405\n"
            "  filter_admin:\n"
            "    cs-username: 'admin'\n"
            "  condition: selection and not filter_admin\n"
            "level: critical"
        ),
        "diff_key": "jenkins_rbac",
    },
    "CICD-03": {
        "id": "CICD-03",
        "title": "Évasion vers l'hôte via /var/run/docker.sock",
        "kill_chain_stage": "Élévation de privilèges / Compromission hôte",
        "owasp": ["CICD-SEC-7"],
        "mitre_attack": ["T1611"],
        "why_it_matters": (
            "Monter /var/run/docker.sock dans un contrôleur Jenkins root équivaut à donner les droits root sur l'hôte Docker : "
            "n'importe quel job ou script Groovy peut lancer un conteneur privilégié avec `-v /:/host` et prendre le contrôle total de l'hôte."
        ),
        "log_signature": r'openat.*"/var/run/docker\.sock"|POST\s+/v1\.[0-9]+/containers/create',
        "detection_rule_type": "Falco",
        "detection_rule": (
            "- rule: Container Accessing Host Docker Socket\n"
            "  desc: Detect any non-exempt container opening /var/run/docker.sock\n"
            "  condition: >\n"
            "    container and open_read and fd.name = /var/run/docker.sock\n"
            "    and not container.name in (docker-proxy)\n"
            "  output: >\n"
            "    Docker socket accessed inside container (user=%user.name\n"
            "    container=%container.name proc=%proc.cmdline)\n"
            "  priority: CRITICAL"
        ),
        "diff_key": "docker_compose",
    },
    "CICD-04": {
        "id": "CICD-04",
        "title": "Accès anonyme lecture/écriture au Registry Docker",
        "kill_chain_stage": "Persistance / Empoisonnement Supply-Chain",
        "owasp": ["CICD-SEC-9"],
        "mitre_attack": ["T1525"],
        "why_it_matters": (
            "Un registre local non authentifié permet à tout acteur sur le réseau d'énumérer les images internes "
            "via `/v2/_catalog` et d'écraser les tags de production par des couches compromises."
        ),
        "log_signature": r'"(GET|PUT|POST)\s+/v2/(_catalog|[^/]+/manifests/)[^"]*"\s+20[01]\s+.*auth\.user=""',
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: Unauthenticated Docker Registry Catalog or Manifest Push\n"
            "status: stable\n"
            "logsource:\n"
            "  product: docker-registry\n"
            "  service: http\n"
            "detection:\n"
            "  selection:\n"
            "    http.request.uri|startswith: '/v2/'\n"
            "    http.response.status: [200, 201]\n"
            "    auth.user.name: ''\n"
            "  condition: selection\n"
            "level: high"
        ),
        "diff_key": "docker_compose",
    },
    "APP-01": {
        "id": "APP-01",
        "title": "Injection SQL sur Flask /search",
        "kill_chain_stage": "Accès initial / Collecte",
        "owasp": ["A03:2021"],
        "mitre_attack": ["T1190"],
        "why_it_matters": (
            "L'interpolation directe d'une f-string dans SQLite `cur.execute()` permet de contourner les clauses WHERE "
            "(`' OR '1'='1`), d'extraire toute la base via UNION SELECT et de divulguer le schéma."
        ),
        "log_signature": r'GET\s+/search\?q=.*(%27|\'|UNION|OR%20|1%3D1)',
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: SQL Injection Attempt Against Flask /search Endpoint\n"
            "status: stable\n"
            "logsource:\n"
            "  category: webserver\n"
            "detection:\n"
            "  selection:\n"
            "    cs-uri-stem: '/search'\n"
            "    cs-uri-query|contains:\n"
            "      - \"%27\"\n"
            "      - \"OR%20\"\n"
            "      - \"UNION\"\n"
            "  condition: selection\n"
            "level: high"
        ),
        "diff_key": "app_py",
    },
    "APP-02": {
        "id": "APP-02",
        "title": "Injection de commandes OS sur Flask /ping",
        "kill_chain_stage": "Exécution / Compromission conteneur",
        "owasp": ["A03:2021"],
        "mitre_attack": ["T1059.004"],
        "why_it_matters": (
            "Passer un paramètre utilisateur `host` dans `subprocess.check_output(..., shell=True)` au sein d'un conteneur root "
            "offre une exécution de code à distance (RCE) immédiate en UID 0 et un pivot sur le réseau interne `devsecops-net`."
        ),
        "log_signature": r'GET\s+/ping\?host=.*(%3B|;|%7C|\||%24|\$|%60)',
        "detection_rule_type": "Falco",
        "detection_rule": (
            "- rule: Shell Spawned by Python Web Process\n"
            "  desc: Detect Flask/Gunicorn spawning /bin/sh or reconnaissance binaries\n"
            "  condition: >\n"
            "    spawned_process and container and proc.pname in (python, python3, gunicorn)\n"
            "    and proc.name in (sh, bash, dash, id, whoami, curl, wget)\n"
            "  output: >\n"
            "    Unexpected shell/tool spawned by Python web app\n"
            "    (parent=%proc.pname cmd=%proc.cmdline container=%container.name)\n"
            "  priority: CRITICAL"
        ),
        "diff_key": "app_py",
    },
    "APP-03": {
        "id": "APP-03",
        "title": "Sonde SSRF / IP non-loopback sur Flask /ping",
        "kill_chain_stage": "Découverte / Accès aux identifiants",
        "owasp": ["A10:2021"],
        "mitre_attack": ["T1552.005"],
        "why_it_matters": (
            "Sans liste blanche IP stricte, `/ping` peut être détourné pour scanner les sous-réseaux privés RFC1918 "
            "ou interroger le service de métadonnées cloud (`169.254.169.254`)."
        ),
        "log_signature": r'GET\s+/ping\?host=(169\.254\.169\.254|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)',
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: SSRF / Cloud Metadata Probe on /ping Endpoint\n"
            "status: stable\n"
            "logsource:\n"
            "  category: webserver\n"
            "detection:\n"
            "  selection:\n"
            "    cs-uri-stem: '/ping'\n"
            "    cs-uri-query|contains:\n"
            "      - '169.254.169.254'\n"
            "      - '10.0.'\n"
            "  condition: selection\n"
            "level: high"
        ),
        "diff_key": "app_py",
    },
    "SCA-DEPS": {
        "id": "SCA-DEPS",
        "title": "Dépendances Python vulnérables (Trivy FS)",
        "kill_chain_stage": "Accès initial / Exécution",
        "owasp": ["CICD-SEC-3", "A06:2021"],
        "mitre_attack": ["T1195.001"],
        "why_it_matters": (
            "Des versions obsolètes de Flask, Werkzeug, Jinja2, PyYAML et urllib3 exposent des CVEs connues "
            "(RCE, SSTI, traversée de chemin) directement dans le traitement des requêtes."
        ),
        "log_signature": r'trivy fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1',
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: High or Critical Fixable Dependency CVE in CI Gate\n"
            "status: stable\n"
            "logsource:\n"
            "  product: trivy\n"
            "  service: fs-scan\n"
            "detection:\n"
            "  selection:\n"
            "    Severity: ['CRITICAL', 'HIGH']\n"
            "    FixedVersion|exists: true\n"
            "  condition: selection\n"
            "level: high"
        ),
        "diff_key": "requirements",
    },
    "SCA-IMG": {
        "id": "SCA-IMG",
        "title": "Image conteneur vulnérable / surchargée (Trivy Image)",
        "kill_chain_stage": "Exécution / Évasion de défense",
        "owasp": ["CICD-SEC-8"],
        "mitre_attack": ["T1610"],
        "why_it_matters": (
            "Debian Buster en fin de vie (`python:3.9-buster`) embarque des centaines de CVEs système non corrigées, "
            "des compilateurs et des shells exécutés en root, élargissant fortement la surface post-exploitation."
        ),
        "log_signature": r'trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed',
        "detection_rule_type": "Sigma",
        "detection_rule": (
            "title: Container Image Built with Fixable Critical/High OS CVEs\n"
            "status: stable\n"
            "logsource:\n"
            "  product: trivy\n"
            "  service: image-scan\n"
            "detection:\n"
            "  selection:\n"
            "    Severity: ['CRITICAL', 'HIGH']\n"
            "    FixedVersion|exists: true\n"
            "  condition: selection\n"
            "level: high"
        ),
        "diff_key": "dockerfile",
    },
}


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


def parse_trivy(path: Path, scanner_name: str = "trivy"):
    data = read_json(path, None)
    if not isinstance(data, dict):
        return None
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    fixable_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    unfixable_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    items = []
    playbook_id = "SCA-DEPS" if scanner_name == "trivy-fs" else "SCA-IMG"

    for result in data.get("Results") or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities") or []:
            sev = (v.get("Severity") or "UNKNOWN").upper()
            if sev not in counts:
                sev = "UNKNOWN"
            fixed_ver = (v.get("FixedVersion") or "").strip()
            is_fixable = bool(fixed_ver)
            counts[sev] += 1
            if is_fixable:
                fixable_counts[sev] += 1
            else:
                unfixable_counts[sev] += 1
            items.append(
                {
                    "id": v.get("VulnerabilityID", ""),
                    "scanner": scanner_name,
                    "severity": sev,
                    "title": v.get("Title") or v.get("VulnerabilityID", ""),
                    "pkg": v.get("PkgName", ""),
                    "installed": v.get("InstalledVersion", ""),
                    "fixed": fixed_ver or "—",
                    "fixable": is_fixable,
                    "location": target,
                    "target": target,
                    "message": (v.get("Title") or v.get("Description") or "")[:240],
                    "playbook_id": playbook_id,
                }
            )

    items.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 9), 0 if x["fixable"] else 1, x["id"]))
    return {
        "counts": counts,
        "fixable_counts": fixable_counts,
        "unfixable_counts": unfixable_counts,
        "crit_high": counts["CRITICAL"] + counts["HIGH"],
        "fixable_crit_high": fixable_counts["CRITICAL"] + fixable_counts["HIGH"],
        "unfixable_crit_high": unfixable_counts["CRITICAL"] + unfixable_counts["HIGH"],
        "total": sum(counts.values()),
        "fixable_total": sum(fixable_counts.values()),
        "unfixable_total": sum(unfixable_counts.values()),
        "top": items[:12],
        "items": items,
    }


def _semgrep_playbook(rule_id: str) -> str:
    low = rule_id.lower()
    if "sql" in low:
        return "APP-01"
    if "subprocess" in low or "shell" in low or "command" in low:
        return "APP-02"
    return "APP-01"


def load_attack_events(phase: str) -> list[dict]:
    jsonl_path = EVIDENCE / phase / "attacks" / "events.jsonl"
    if jsonl_path.exists():
        events = []
        for raw_line in jsonl_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        if events:
            return events

    # Graceful fallback to legacy checks/summary.json when JSONL hasn't been generated yet
    summary = read_json(EVIDENCE / phase / "checks" / "summary.json", None)
    if not isinstance(summary, dict):
        return []
    fallback_map = [
        ("secrets_exposure", "CICD-01", "Hardcoded Secrets Exposed in Git Repository", "cicd", ["CICD-SEC-6"], "Credential Access", "T1552.001"),
        ("rbac_script_console", "CICD-02", "Jenkins Script Console RBAC Abuse", "cicd", ["CICD-SEC-1", "CICD-SEC-2"], "Privilege Escalation", "T1078"),
        ("docker_sock_isolation", "CICD-03", "Host Docker Socket Escape from CI Controller", "cicd", ["CICD-SEC-7"], "Privilege Escalation", "T1611"),
        ("registry_auth", "CICD-04", "Anonymous Docker Registry Read/Push Access", "cicd", ["CICD-SEC-9"], "Persistence", "T1525"),
        ("app_sqli", "APP-01", "Flask /search SQL Injection", "app", ["A03:2021"], "Initial Access", "T1190"),
        ("app_cmdi", "APP-02", "Flask /ping OS Command Injection", "app", ["A03:2021"], "Execution", "T1059.004"),
        ("app_ssrf", "APP-03", "Flask /ping Non-Loopback / SSRF Probe", "app", ["A10:2021"], "Discovery", "T1552.005"),
    ]
    out = []
    for key, sid, title, cat, owasp, tactic, tech_id in fallback_map:
        if key not in summary:
            continue
        pb = PLAYBOOKS.get(sid, {})
        out.append(
            {
                "timestamp": "",
                "phase": phase,
                "scenario_id": sid,
                "key": key,
                "title": title,
                "category": cat,
                "owasp": owasp,
                "mitre_attack": [{"id": tech_id, "tactic": tactic, "name": title}],
                "target": "",
                "request": {"method": "CHECK", "command": f"make attacks-{phase}", "payload": ""},
                "response": {"http_status": 0, "headers": {}, "body_snippet": "(legacy summary.json — re-run make attacks to capture raw transcripts)"},
                "container_logs": {"container": "", "excerpt": ""},
                "verdict": summary[key],
                "detail": f"Loaded from checks/summary.json ({summary[key]})",
                "blast_radius": pb.get("why_it_matters", ""),
                "defensive_control": "",
            }
        )
    return out


def collect_phase(phase: str):
    base = EVIDENCE / phase
    gitleaks_raw = read_json(base / "gitleaks.json", None)
    semgrep_raw = read_json(base / "semgrep.json", None)
    trivy_fs = parse_trivy(base / "trivy-fs.json", "trivy-fs")
    trivy_img = parse_trivy(base / "trivy-image.json", "trivy-image")
    checks = read_json(base / "checks" / "summary.json", None)
    posture = read_json(base / "posture.json", None)
    attack_events = load_attack_events(phase)

    has_data = any(
        x is not None for x in (gitleaks_raw, semgrep_raw, trivy_fs, trivy_img, checks)
    ) or bool(attack_events)

    secrets = []
    if isinstance(gitleaks_raw, list):
        for item in gitleaks_raw:
            secrets.append(
                {
                    "id": item.get("RuleID", "secret"),
                    "scanner": "gitleaks",
                    "severity": "CRITICAL",
                    "rule": item.get("RuleID", ""),
                    "title": item.get("Description") or item.get("RuleID", ""),
                    "file": item.get("File", ""),
                    "line": item.get("StartLine", 0),
                    "location": f"{item.get('File', '')}:{item.get('StartLine', 0)}",
                    "pkg": item.get("File", ""),
                    "installed": f"line {item.get('StartLine', 0)}",
                    "fixed": "Remove & rotate",
                    "fixable": True,
                    "match": redact(str(item.get("Secret") or item.get("Match") or "")),
                    "message": f"Secret match ({redact(str(item.get('Secret') or item.get('Match') or ''))})",
                    "playbook_id": "CICD-01",
                }
            )

    sast = []
    if isinstance(semgrep_raw, dict):
        for item in semgrep_raw.get("results") or []:
            raw_sev = ((item.get("extra") or {}).get("severity") or "WARNING").upper()
            norm_sev = SEMGREP_SEVERITY_MAP.get(raw_sev, "MEDIUM")
            check_id = item.get("check_id", "")
            short_rule = check_id.split(".")[-1]
            fname = Path(item.get("path", "")).name
            line_no = (item.get("start") or {}).get("line", 0)
            sast.append(
                {
                    "id": short_rule,
                    "scanner": "semgrep",
                    "severity": norm_sev,
                    "raw_severity": raw_sev,
                    "rule": short_rule,
                    "title": check_id,
                    "file": fname,
                    "line": line_no,
                    "location": f"{fname}:{line_no}",
                    "pkg": fname,
                    "installed": f"line {line_no}",
                    "fixed": "Code fix",
                    "fixable": True,
                    "message": (item.get("extra") or {}).get("message", ""),
                    "playbook_id": _semgrep_playbook(check_id),
                }
            )

    # Strip heavy full `items` from /api/state summary to keep overview payload lean;
    # full untruncated findings are served via /api/findings.
    def _trivy_summary(parsed):
        if parsed is None:
            return None
        return {k: v for k, v in parsed.items() if k != "items"}

    return {
        "present": has_data,
        "secrets_count": len(secrets) if isinstance(gitleaks_raw, list) else None,
        "secrets": secrets,
        "sast_count": len(sast) if isinstance(semgrep_raw, dict) else None,
        "sast": sast,
        "trivy_fs": _trivy_summary(trivy_fs),
        "trivy_img": _trivy_summary(trivy_img),
        "checks": checks or {},
        "posture": posture or {},
        "attacks_count": len(attack_events),
    }


def query_findings(
    phase: str = "before",
    scanner: str = "all",
    severities: list[str] | None = None,
    fixable: str = "all",
    q: str = "",
) -> dict:
    phase = phase if phase in ("before", "after") else "before"
    base = EVIDENCE / phase
    all_items: list[dict] = []

    gitleaks_raw = read_json(base / "gitleaks.json", None)
    if isinstance(gitleaks_raw, list):
        for item in gitleaks_raw:
            redacted = redact(str(item.get("Secret") or item.get("Match") or ""))
            all_items.append(
                {
                    "id": item.get("RuleID", "secret"),
                    "scanner": "gitleaks",
                    "severity": "CRITICAL",
                    "title": item.get("Description") or item.get("RuleID", ""),
                    "location": f"{item.get('File', '')}:{item.get('StartLine', 0)}",
                    "pkg": item.get("File", ""),
                    "installed": f"line {item.get('StartLine', 0)}",
                    "fixed": "Remove & rotate",
                    "fixable": True,
                    "message": f"Leaked credential pattern: {redacted}",
                    "playbook_id": "CICD-01",
                }
            )

    semgrep_raw = read_json(base / "semgrep.json", None)
    if isinstance(semgrep_raw, dict):
        for item in semgrep_raw.get("results") or []:
            raw_sev = ((item.get("extra") or {}).get("severity") or "WARNING").upper()
            norm_sev = SEMGREP_SEVERITY_MAP.get(raw_sev, "MEDIUM")
            check_id = item.get("check_id", "")
            short_rule = check_id.split(".")[-1]
            fname = Path(item.get("path", "")).name
            line_no = (item.get("start") or {}).get("line", 0)
            all_items.append(
                {
                    "id": short_rule,
                    "scanner": "semgrep",
                    "severity": norm_sev,
                    "title": check_id,
                    "location": f"{fname}:{line_no}",
                    "pkg": fname,
                    "installed": f"line {line_no}",
                    "fixed": "Remediation in hardened/",
                    "fixable": True,
                    "message": (item.get("extra") or {}).get("message", ""),
                    "playbook_id": _semgrep_playbook(check_id),
                }
            )

    for fname, sc_name in (("trivy-fs.json", "trivy-fs"), ("trivy-image.json", "trivy-image")):
        parsed = parse_trivy(base / fname, sc_name)
        if parsed:
            all_items.extend(parsed["items"])

    all_items.sort(
        key=lambda x: (
            SEVERITY_ORDER.get(x["severity"], 9),
            0 if x["fixable"] else 1,
            x["scanner"],
            x["id"],
        )
    )

    summary = {
        "by_scanner": {"gitleaks": 0, "semgrep": 0, "trivy-fs": 0, "trivy-image": 0},
        "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
        "fixable": 0,
        "unfixable": 0,
    }
    for it in all_items:
        summary["by_scanner"][it["scanner"]] = summary["by_scanner"].get(it["scanner"], 0) + 1
        summary["by_severity"][it["severity"]] = summary["by_severity"].get(it["severity"], 0) + 1
        if it["fixable"]:
            summary["fixable"] += 1
        else:
            summary["unfixable"] += 1

    sev_set = {s.upper() for s in (severities or []) if s}
    q_low = q.strip().lower()

    filtered = []
    for it in all_items:
        if scanner and scanner != "all" and it["scanner"] != scanner:
            continue
        if sev_set and it["severity"] not in sev_set:
            continue
        if fixable == "true" and not it["fixable"]:
            continue
        if fixable == "false" and it["fixable"]:
            continue
        if q_low:
            hay = " ".join(
                str(it.get(k, "")) for k in ("id", "title", "pkg", "location", "installed", "fixed", "message")
            ).lower()
            if q_low not in hay:
                continue
        filtered.append(it)

    return {
        "phase": phase,
        "total": len(all_items),
        "filtered": len(filtered),
        "summary": summary,
        "items": filtered,
    }


def query_attacks(
    phase: str = "all",
    verdict: str = "all",
    category: str = "all",
    tactic: str = "all",
) -> dict:
    phases = ["before", "after"] if phase == "all" else ([phase] if phase in ("before", "after") else ["before", "after"])
    all_events: list[dict] = []
    for p in phases:
        all_events.extend(load_attack_events(p))

    tactics_set = set()
    for ev in all_events:
        for tech in ev.get("mitre_attack") or []:
            if tech.get("tactic"):
                tactics_set.add(tech["tactic"])

    filtered = []
    for ev in all_events:
        if verdict and verdict != "all" and ev.get("verdict") != verdict:
            continue
        if category and category != "all" and ev.get("category") != category:
            continue
        if tactic and tactic != "all":
            ev_tactics = {t.get("tactic", "") for t in (ev.get("mitre_attack") or [])}
            if tactic not in ev_tactics:
                continue
        filtered.append(ev)

    return {
        "total": len(all_events),
        "filtered": len(filtered),
        "tactics": sorted(tactics_set),
        "events": filtered,
    }


def _unified_diff(before_path: Path, after_path: Path, before_label: str, after_label: str) -> str:
    b_lines = before_path.read_text(encoding="utf-8").splitlines() if before_path.exists() else []
    a_lines = after_path.read_text(encoding="utf-8").splitlines() if after_path.exists() else []
    return "\n".join(
        difflib.unified_diff(b_lines, a_lines, fromfile=before_label, tofile=after_label, lineterm="", n=3)
    )


def _compose_profile_diff(compose_path: Path) -> str:
    if not compose_path.exists():
        return ""
    lines = compose_path.read_text(encoding="utf-8").splitlines()
    vuln_start = next((i for i, l in enumerate(lines) if "VULNERABLE PROFILE" in l), None)
    hard_start = next((i for i, l in enumerate(lines) if "HARDENED PROFILE" in l), None)
    net_start = next((i for i, l in enumerate(lines) if l.startswith("networks:")), len(lines))
    if vuln_start is None or hard_start is None:
        return ""
    vuln_block = lines[vuln_start:hard_start]
    hard_block = lines[hard_start:net_start]
    return "\n".join(
        difflib.unified_diff(
            vuln_block,
            hard_block,
            fromfile="docker-compose.yml (vulnerable profile)",
            tofile="docker-compose.yml (hardened profile)",
            lineterm="",
            n=3,
        )
    )


def build_diffs() -> dict:
    return {
        "app_py": {
            "title": "Application Flask (Corrections SQLi, CMDi, SSRF)",
            "before_file": "app/vulnerable/app.py",
            "after_file": "app/hardened/app.py",
            "diff": _unified_diff(
                ROOT / "app/vulnerable/app.py",
                ROOT / "app/hardened/app.py",
                "app/vulnerable/app.py",
                "app/hardened/app.py",
            ),
        },
        "dockerfile": {
            "title": "Durcissement Conteneur (Alpine multi-stage, non-root, Gunicorn)",
            "before_file": "app/vulnerable/Dockerfile",
            "after_file": "app/hardened/Dockerfile",
            "diff": _unified_diff(
                ROOT / "app/vulnerable/Dockerfile",
                ROOT / "app/hardened/Dockerfile",
                "app/vulnerable/Dockerfile",
                "app/hardened/Dockerfile",
            ),
        },
        "requirements": {
            "title": "Épinglage des dépendances Python (Correction Trivy FS)",
            "before_file": "app/vulnerable/requirements.txt",
            "after_file": "app/hardened/requirements.txt",
            "diff": _unified_diff(
                ROOT / "app/vulnerable/requirements.txt",
                ROOT / "app/hardened/requirements.txt",
                "app/vulnerable/requirements.txt",
                "app/hardened/requirements.txt",
            ),
        },
        "jenkinsfile": {
            "title": "Quality Gates Pipeline CI/CD (Gitleaks, Semgrep, Trivy)",
            "before_file": "app/vulnerable/Jenkinsfile",
            "after_file": "app/hardened/Jenkinsfile",
            "diff": _unified_diff(
                ROOT / "app/vulnerable/Jenkinsfile",
                ROOT / "app/hardened/Jenkinsfile",
                "app/vulnerable/Jenkinsfile",
                "app/hardened/Jenkinsfile",
            ),
        },
        "jenkins_rbac": {
            "title": "Stratégie RBAC Jenkins au moindre privilège",
            "before_file": "infra/jenkins/init-vulnerable.groovy",
            "after_file": "infra/jenkins/init-hardened.groovy",
            "diff": _unified_diff(
                ROOT / "infra/jenkins/init-vulnerable.groovy",
                ROOT / "infra/jenkins/init-hardened.groovy",
                "infra/jenkins/init-vulnerable.groovy",
                "infra/jenkins/init-hardened.groovy",
            ),
        },
        "docker_compose": {
            "title": "Isolation Infrastructure (docker.sock, Auth Registry, App read-only)",
            "before_file": "docker-compose.yml (vulnerable)",
            "after_file": "docker-compose.yml (hardened)",
            "diff": _compose_profile_diff(ROOT / "docker-compose.yml"),
        },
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
            "app": {**probe_http("http://127.0.0.1:5001/health"), "url": "http://localhost:5001/health"},
        }
    return {
        "before": collect_phase("before"),
        "after": collect_phase("after"),
        "services": services,
        "benchmark": read_json(EVIDENCE / "image-benchmark.json", None),
    }


class DashboardHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status: int = 200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        def q1(name: str, default: str = "") -> str:
            vals = qs.get(name)
            return vals[0] if vals else default

        if path == "/api/state":
            self._send_json(build_state())
            return

        if path == "/api/findings":
            raw_sev = q1("severity", "")
            sevs = [s.strip() for s in raw_sev.split(",") if s.strip()] if raw_sev else []
            self._send_json(
                query_findings(
                    phase=q1("phase", "before"),
                    scanner=q1("scanner", "all"),
                    severities=sevs,
                    fixable=q1("fixable", "all"),
                    q=q1("q", ""),
                )
            )
            return

        if path == "/api/attacks":
            self._send_json(
                query_attacks(
                    phase=q1("phase", "all"),
                    verdict=q1("verdict", "all"),
                    category=q1("category", "all"),
                    tactic=q1("tactic", "all"),
                )
            )
            return

        if path == "/api/playbooks":
            self._send_json(PLAYBOOKS)
            return

        if path == "/api/diffs":
            self._send_json(build_diffs())
            return

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        if path in ("/", "/index.html"):
            body = HTML_PATH.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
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
    print(f"[+] Purple-Team Defensive Analysis Workbench running at http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Workbench stopped.")


if __name__ == "__main__":
    main()
