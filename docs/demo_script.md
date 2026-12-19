# Client Showcase Script — Purple-Team Defensive Analysis Workbench

**Recommended duration:** 4 to 6 minutes  
**Audience:** Client, CISO, DevSecOps engineers, or technical jury  
**Local URL:** `http://127.0.0.1:8090/`

---

## Pre-Demo Setup (30 seconds)

1. Start the local workbench in terminal 1:
   ```bash
   make dashboard
   ```
2. *(Optional — arrow-key browser navigation via MCP)* Start the interactive presenter in terminal 2:
   ```bash
   make demo-mcp
   ```
   - Press **`→` (Right Arrow)** / **`Space`** or **`←` (Left Arrow)** to drive Chrome via `chrome-devtools-mcp` while reading the live speaker cue cards in your terminal.
   - If focused directly on the browser window, **`←` / `→`** also cycles through the 4 tabs, and **`Esc`** closes the Playbook drawer.

---

## 7-Step Live Walkthrough

### Step 1 — Overview & Live Service Health (30 s)
**On screen:** *Chaîne d'attaque & Verrous* tab (top of page, light mode).

**What this feature does:**
- **Live service health probes** (`Gitea :3030`, `Jenkins :8085`, `Registry :5050`, `App Flask :5001`): the Python backend actively probes each lab service and shows live status.
- **Refresh button (*Actualiser les preuves*)**: reloads `/api/state`, `/api/playbooks`, and `/api/diffs` from `evidence/` in one click without restarting the server.

**What to say:**
> "Welcome. This is our Purple-Team Defensive Analysis Workbench. Instead of showing static vanity counts, it links scanner findings, raw before-and-after attack telemetry, SOC detection rules, and exact repository fixes. At the top, it monitors all four CI/CD services in real time."

---

### Step 2 — Attack Kill-Chain, Chokepoints & Alpine Benchmark (60 s)
**On screen:** *Chaîne de compromission CI/CD* (`CICD-01..04`), *Chaîne applicative Flask* (`APP-01..03`), before/after deltas, and the *Benchmark d'images Docker* table.

**What this feature does:**
- **Visual Kill-Chain**: shows how 4 CI/CD infrastructure flaws and 3 runtime Flask flaws chain into host compromise, highlighting every chokepoint flipping from `VULNÉRABLE` to `BLOQUÉ`.
- **Posture deltas**: compares Before vs After (`Secrets: 1 → 0`, `Semgrep: 7 → 0`, `Trivy FS Crit/High: 12 → 0`, `Trivy Image Crit/High: 432 → 0`).
- **Image benchmark**: displays real Trivy measurements comparing `python:3.12-alpine` (57.5 MB, 0 Crit/High), `python:3.12-slim` (120.1 MB, 62 Crit/High), and `distroless` (56.7 MB, 127 Crit/High).

**What to say:**
> "Here you see the full attack path: a leaked secret in Git, RBAC abuse on the Jenkins Script Console, container escape via `docker.sock`, an unauthenticated Docker registry, plus three runtime Flask flaws (SQLi, OS command injection, SSRF). After hardening and migrating to a multi-stage `python:3.12-alpine` image, all 7 chokepoints are enforced and Critical/High image CVEs drop from 432 to zero."

---

### Step 3 — Attack Log Inspector & JSONL Telemetry (60 s)
**On screen:** *Inspecteur d'attaques* tab with **`APP-01 / avant`** expanded.

**What this feature does:**
- **Filterable timeline** (`/api/attacks`): reads structured `evidence/<phase>/attacks/events.jsonl` and filters all 14 runs by phase, verdict, category, and MITRE ATT&CK tactic.
- **Correlated raw evidence**: each expanded event shows the exact redacted request, raw HTTP response, and correlated `docker logs` excerpt from the target container.

**What to say:**
> "When an auditor or client asks for hard proof, the Attack Log Inspector gives the raw telemetry for every probe. On `APP-01` (SQL injection), you see the exact request, the HTTP 200 dumping the database in the vulnerable build, and the correlated `lab-app-vuln` container log on the right. In the hardened build, parameterized queries return an empty list and block the attack."

---

### Step 4 — Defender Playbook: Blast Radius, Sigma Rule & Diff (45 s)
**On screen:** *Playbook Défenseur* slide-over drawer open on **`CICD-02`** (Jenkins RBAC `/scriptText`).

**What this feature does:**
- **Contextual drawer** (`/api/playbooks`): opens from any kill-chain card or finding.
- **Three defender sections**: blast radius, a copy-ready **Sigma / Falco** detection rule (*Copier la règle*), and the exact remediation diff from the repository.

**What to say:**
> "Finding issues is only half the job—we also arm SOC and DevOps teams immediately. Opening the Defender Playbook gives the blast radius, a ready-to-copy Sigma rule to alert on unauthorized `/scriptText` calls, and the exact fix in `init-hardened.groovy`."

---

### Step 5 — Triage-Ready Vulnerability Explorer (Zero Truncation) (45 s)
**On screen:** *Explorateur de vulnérabilités* tab (`/api/findings`).

**What this feature does:**
- **Zero-truncation inventory**: normalizes 100% of Gitleaks, Semgrep, and Trivy (FS + Image) findings with clean pagination.
- **Multi-filter triage**: Before/After toggle, scanner, severity (`Critique`, `Élevée`, `Moyenne`, `Faible`), **fixable only** (`FixedVersion` present), and full-text search.
- **Server-side secret masking**: Gitleaks credentials are redacted before JSON serialization.

**What to say:**
> "Unlike dashboards that silently truncate results, this explorer exposes 100% of findings. Your team can filter for Critical/High vulnerabilities that already have a `FixedVersion` to prioritize patching right away—and switching to the After tab confirms zero Critical or High findings remain."

---

### Step 6 — Live Remediation Diffs (45 s)
**On screen:** *Correctifs (Diffs)* tab (`/api/diffs`), viewing **`app/app.py`** and **`Dockerfile`**.

**What this feature does:**
- **Live unified diffs**: computes before/after diffs on the fly via `difflib` directly from the repository (`app.py`, `Dockerfile`, `requirements.txt`, `Jenkinsfile`, and Jenkins Groovy init scripts).

**What to say:**
> "For developers, the Remediation Diffs tab computes exact before-and-after diffs directly from the repository: parameterized SQL queries, shell-free IP validation, multi-stage non-root Alpine Dockerfile, and least-privilege Jenkins RBAC."

---

### Step 7 — Dark Mode & Wrap-Up (20 s)
**On screen:** Back to *Chaîne d'attaque & Verrous* in **Dark mode**.

**What this feature does:**
- **Light/Dark theme toggle**: adjusts contrast for SOC monitors and conference room projectors, persisted in `localStorage`.

**What to say:**
> "Finally, the workbench includes a high-contrast dark mode designed for SOC displays and big-screen presentations. The entire lab is 100% reproducible via Docker Compose and our `Makefile`. Do you have any questions, or would you like to drill into a specific scenario?"

---

## Quick Feature & Endpoint Reference

| UI Feature | Backend Endpoint | Purpose |
| :--- | :--- | :--- |
| Service health & KPIs | `GET /api/state` | Live HTTP probes for all 4 services + Before/After metrics + Alpine benchmark |
| Kill-Chain & Chokepoints | `GET /api/state` | Visualizes all 7 scenarios (`CICD-01..04`, `APP-01..03`) |
| Attack Log Inspector | `GET /api/attacks` | Reads/filters JSONL telemetry (`events.jsonl`) with correlated container logs |
| Defender Playbook | `GET /api/playbooks` | Blast radius, Sigma/Falco detection rules, and remediation diffs |
| Vulnerability Explorer | `GET /api/findings` | Full zero-truncation triage across Gitleaks (masked), Semgrep, and Trivy |
| Remediation Diffs | `GET /api/diffs` | Live unified diffs between `vulnerable` and `hardened` repo files |
| Keyboard navigation | `←` / `→` / `Esc` | Cycle tabs directly in the browser and close the Playbook drawer |
