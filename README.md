# DevSecOps Penetration Testing Lab

> **Sujet 9** — *DevSecOps Penetration Testing : Audit avancé d'une infrastructure CI/CD*

A reproducible Docker-based CI/CD security lab comparing a deliberately **vulnerable** stack against a **hardened** stack across four automated audit tools (**Gitleaks**, **Semgrep**, **Trivy FS/Image**) and four controlled security posture checks.

## Architecture

The lab runs two mutually exclusive Docker Compose profiles (`vulnerable` and `hardened`) alongside a shared Gitea instance:

| Service | Host Port | `vulnerable` profile | `hardened` profile |
| --- | --- | --- | --- |
| **Gitea** | `3030` | Hosts `flask-shop` (`main` + `hardened` branches) | Shared |
| **Jenkins** | `8085` | `root` user, permissive RBAC, `/var/run/docker.sock` mounted | UID `1000`, `cap_drop: ALL`, `no-new-privileges`, least-privilege RBAC, no Docker socket |
| **Docker Registry** | `5050` | Anonymous pull/push (`/v2/_catalog` → `200`) | `htpasswd` authentication (`/v2/_catalog` → `401`) |
| **Dashboard** *(optional)* | `8090` | Local web UI displaying live service status & before/after audit results | Same |

Target application: **`flask-shop`** (Python/Flask + SQLite). `app/vulnerable/` ships with intentional SQL injection, OS command injection, weak secret, `debug=True`, outdated packages, and `python:3.9-buster`. `app/hardened/` fixes these with parameterized queries, strict IP validation (`shell=False`), non-root `appuser`, `gunicorn`, updated dependencies, and `python:3.12-slim`.

## Prerequisites

- Docker & Docker Compose v2
- `make`, `curl`, `git`, `python3`
- *(Optional)* `pdflatex` (`texlive-latexrecommended`, `texlive-fontsrecommended`, `texlive-pictures`) to rebuild the LaTeX report and slides

## Quickstart

Run the full before/after audit workflow:

```bash
# 1. Start the vulnerable stack and seed the Gitea repository
make up-vuln
make bootstrap

# 2. Run baseline security scans and posture checks
make audit-before
make attacks-before

# 3. Switch to the hardened stack and re-run scans and checks
make up-hardened
make audit-after
make attacks-after

# 4. Generate comparison tables (evidence/comparison.md & report/tables/comparison.tex)
make compare
```

Stop containers and remove all lab volumes when finished:

```bash
make clean
```

## Results (Before vs After)

| Metric / Control | Vulnerable (`before`) | Hardened (`after`) |
| --- | :---: | :---: |
| Exposed secrets (Gitleaks) | 1 | 0 |
| SAST alerts (Semgrep) | 7 | 0 |
| Dependency CVEs Crit/High (Trivy FS) | 12 | 0 |
| Dependency CVEs Total (Trivy FS) | 33 | 6 |
| Docker Image CVEs Crit/High (Trivy) | 432 | 60 |
| Docker Image CVEs Total (Trivy) | 1144 | 249 |
| Scenario 1 — Secret exposure (`.env.bak`) | `VULNERABLE` | `BLOCKED` |
| Scenario 2 — RBAC / Jenkins Script Console abuse | `VULNERABLE` | `BLOCKED` |
| Scenario 3 — `/var/run/docker.sock` exposure | `VULNERABLE` | `BLOCKED` |
| Scenario 4 — Unauthenticated Docker Registry | `VULNERABLE` | `BLOCKED` |

## Additional Targets

```bash
make dashboard   # Launch local results dashboard at http://localhost:8090
make test        # Run unit tests (hardened Flask app & report comparison logic)
make pdf         # Compile report/rapport.pdf and slides/presentation.pdf
```

## Project Layout

- `docker-compose.yml` & `infra/` — Compose profiles, Jenkins Groovy init scripts, and Registry auth setup.
- `app/vulnerable/` & `app/hardened/` — Target Flask app, `Dockerfile`, `requirements.txt`, and `Jenkinsfile`.
- `scripts/` — Lab bootstrap (`bootstrap.sh`), containerized scanners (`audit.sh`), posture checks (`checks/run_checks.sh`), and report generator (`compare.py`).
- `dashboard/` — Local zero-dependency web dashboard (`server.py`, `index.html`).
- `tests/` — Unit tests (`test_lab.py`).
- `report/` & `slides/` — French academic LaTeX report (`rapport.pdf`) and Beamer presentation (`presentation.pdf`).
- `docs/` — Technical documentation (`architecture.md`, `preuves.md`, `video_storyboard.md`).

## Notes

- **Synthetic secrets only**: No real credentials are committed; `scripts/bootstrap.sh` generates the synthetic test secret dynamically when seeding Gitea.
- **Port offsets**: Services use `:3030`, `:8085`, and `:5050` instead of default ports to avoid collisions with local services.
- **Evidence directory**: `evidence/` is gitignored and populated by `make audit-*`, `make attacks-*`, and `make compare`.
