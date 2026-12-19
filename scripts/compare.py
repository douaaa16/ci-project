#!/usr/bin/env python3
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"


def load_json(path: Path):
    if not path.exists():
        raise SystemExit(f"Missing required evidence file: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON in {path}: {exc}") from exc


def count_trivy(path: Path):
    data = load_json(path)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            sev = vuln.get("Severity", "").upper()
            if sev in counts:
                counts[sev] += 1
    return counts


def count_trivy_fixable(path: Path):
    data = load_json(path)
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            if not vuln.get("FixedVersion"):
                continue
            sev = vuln.get("Severity", "").upper()
            if sev in counts:
                counts[sev] += 1
    return counts


def collect(phase: str):
    base = EVIDENCE / phase
    gitleaks = load_json(base / "gitleaks.json")
    semgrep = load_json(base / "semgrep.json")
    trivy_fs = count_trivy(base / "trivy-fs.json")
    trivy_img = count_trivy(base / "trivy-image.json")
    trivy_img_fix = count_trivy_fixable(base / "trivy-image.json")
    checks = load_json(base / "checks" / "summary.json")

    return {
        "secrets": len(gitleaks) if isinstance(gitleaks, list) else 0,
        "sast": len(semgrep.get("results", []) or []),
        "fs_crit_high": trivy_fs["CRITICAL"] + trivy_fs["HIGH"],
        "fs_total": sum(trivy_fs.values()),
        "img_crit_high": trivy_img["CRITICAL"] + trivy_img["HIGH"],
        "img_fixable_crit_high": trivy_img_fix["CRITICAL"] + trivy_img_fix["HIGH"],
        "img_total": sum(trivy_img.values()),
        "checks": checks,
    }


def main():
    before = collect("before")
    after = collect("after")

    rows = [
        ("Secrets exposés (Gitleaks)", before["secrets"], after["secrets"]),
        ("Alertes SAST (Semgrep)", before["sast"], after["sast"]),
        ("CVEs Dépendances Crit/High (Trivy FS)", before["fs_crit_high"], after["fs_crit_high"]),
        ("CVEs Dépendances Total (Trivy FS)", before["fs_total"], after["fs_total"]),
        ("CVEs Image Docker Crit/High (Trivy)", before["img_crit_high"], after["img_crit_high"]),
        ("CVEs Image Fixables Crit/High (Trivy)", before["img_fixable_crit_high"], after["img_fixable_crit_high"]),
        ("CVEs Image Docker Total (Trivy)", before["img_total"], after["img_total"]),
        (
            "Scénario 1 : Fuite de secrets",
            before["checks"].get("secrets_exposure", "N/A"),
            after["checks"].get("secrets_exposure", "N/A"),
        ),
        (
            "Scénario 2 : Abus RBAC / Script Console",
            before["checks"].get("rbac_script_console", "N/A"),
            after["checks"].get("rbac_script_console", "N/A"),
        ),
        (
            "Scénario 3 : Exposition docker.sock",
            before["checks"].get("docker_sock_isolation", "N/A"),
            after["checks"].get("docker_sock_isolation", "N/A"),
        ),
        (
            "Scénario 4 : Registry anonyme",
            before["checks"].get("registry_auth", "N/A"),
            after["checks"].get("registry_auth", "N/A"),
        ),
        (
            "Scénario 5 : Injection SQL (/search)",
            before["checks"].get("app_sqli", "N/A"),
            after["checks"].get("app_sqli", "N/A"),
        ),
        (
            "Scénario 6 : Injection de commandes (/ping)",
            before["checks"].get("app_cmdi", "N/A"),
            after["checks"].get("app_cmdi", "N/A"),
        ),
        (
            "Scénario 7 : SSRF / IP non-loopback (/ping)",
            before["checks"].get("app_ssrf", "N/A"),
            after["checks"].get("app_ssrf", "N/A"),
        ),
    ]

    md_lines = [
        "# Comparaison Sécurité Avant / Après Durcissement",
        "",
        "| Métrique / Contrôle | Avant (Vulnérable) | Après (Durci) |",
        "| --- | :---: | :---: |",
    ]
    for label, b, a in rows:
        md_lines.append(f"| {label} | {b} | {a} |")

    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "comparison.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    tex_dir = ROOT / "report" / "tables"
    tex_dir.mkdir(parents=True, exist_ok=True)
    tex_lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        r"\singlespacing",
        r"\small",
        r"\caption{Comparaison des résultats d'audit avant et après durcissement DevSecOps}",
        r"\label{tab:comparison}",
        r"\renewcommand{\arraystretch}{1.18}",
        r"\begin{tabular}{|p{7.8cm}|>{\centering\arraybackslash}p{3.2cm}|>{\centering\arraybackslash}p{3.2cm}|}",
        r"\hline",
        r"\rowcolor{emsiblue}",
        r"\textcolor{white}{\textbf{Métrique / Contrôle}} & \textcolor{white}{\textbf{Avant (Vulnérable)}} & \textcolor{white}{\textbf{Après (Durci)}} \\",
        r"\hline",
    ]
    for idx, (label, b, a) in enumerate(rows):
        safe_label = label.replace("_", r"\_")
        if idx % 2 == 1:
            tex_lines.append(r"\rowcolor{rowgray}")
        tex_lines.append(f"{safe_label} & {b} & {a} \\\\")
        tex_lines.append(r"\hline")
    tex_lines.extend([r"\end{tabular}", r"\end{table}"])
    (tex_dir / "comparison.tex").write_text("\n".join(tex_lines) + "\n", encoding="utf-8")

    print("\n".join(md_lines))


if __name__ == "__main__":
    main()
