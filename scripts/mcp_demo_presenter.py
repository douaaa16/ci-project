#!/usr/bin/env python3
"""
Interactive MCP Arrow-Key Demo Presenter for the Purple-Team Workbench.

Drives Chrome via the `chrome-devtools-mcp` server over real MCP JSON-RPC 2.0
(stdio) while displaying French client-showcase speaker notes in the terminal.

Controls:
  Right Arrow / Space  Next demo step
  Left Arrow           Previous demo step
  1..7                 Jump directly to step 1..7
  r                    Re-apply current step in the browser
  q / Ctrl+C           Quit and close MCP server

Usage:
  python3 scripts/mcp_demo_presenter.py
  python3 scripts/mcp_demo_presenter.py --url http://127.0.0.1:8090/
  python3 scripts/mcp_demo_presenter.py --browser-url http://127.0.0.1:9222
  python3 scripts/mcp_demo_presenter.py --dry-run
  python3 scripts/mcp_demo_presenter.py --list
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import termios
import tty


DEMO_STEPS = [
    {
        "id": 1,
        "title": "Overview & Live Service Health",
        "duration": "30 s",
        "function_summary": (
            "Live HTTP health probes for all 4 services (Gitea :3030, Jenkins :8085, "
            "Registry :5050, Flask App :5001) + 'Actualiser les preuves' refresh button (/api/state)."
        ),
        "pitch": (
            "\"Welcome. This is our Purple-Team Defensive Analysis Workbench. At the top, "
            "it probes all four CI/CD lab services in real time and reloads every JSON/JSONL "
            "evidence artifact in one click without restarting the server.\""
        ),
        "action": {
            "theme": "light",
            "closeDrawer": True,
            "view": "killchain",
            "scrollTop": True,
        },
    },
    {
        "id": 2,
        "title": "Attack Kill-Chain, Chokepoints & Alpine Benchmark",
        "duration": "60 s",
        "function_summary": (
            "Visualizes all 7 scenarios (CICD-01..04 + APP-01..03) flipping from "
            "VULNERABLE to BLOCKED, before/after deltas (432 -> 0 Crit/High), and the Trivy image benchmark."
        ),
        "pitch": (
            "\"This view connects our 4 CI/CD infrastructure flaws and 3 runtime Flask "
            "vulnerabilities into a single kill-chain. After hardening and migrating to a "
            "multi-stage python:3.12-alpine image, all 7 chokepoints are enforced and "
            "Critical/High container CVEs drop from 432 to zero.\""
        ),
        "action": {
            "theme": "light",
            "closeDrawer": True,
            "view": "killchain",
            "scrollToSelector": "#benchmarkPanel",
        },
    },
    {
        "id": 3,
        "title": "Attack Log Inspector & JSONL Telemetry (APP-01 expanded)",
        "duration": "60 s",
        "function_summary": (
            "Filterable timeline (/api/attacks) of all 14 probe runs (events.jsonl): "
            "redacted command, raw HTTP response, and correlated Docker container logs."
        ),
        "pitch": (
            "\"When you need raw proof, the Attack Log Inspector shows the exact telemetry "
            "for every probe. Here on APP-01 (SQL injection), you see the request, the HTTP 200 "
            "dumping the database in the vulnerable build, and the correlated lab-app-vuln log "
            "on the right. In the hardened build, parameterized queries return an empty list "
            "and block the attack.\""
        ),
        "action": {
            "theme": "light",
            "closeDrawer": True,
            "view": "attacks",
            "expandAttackId": "APP-01",
        },
    },
    {
        "id": 4,
        "title": "Defender Playbook: Blast Radius, Sigma Rule & Diff (CICD-02)",
        "duration": "45 s",
        "function_summary": (
            "Slide-over drawer (/api/playbooks): blast radius, copy-ready Sigma/Falco "
            "detection rule, and the exact remediation diff from the repository."
        ),
        "pitch": (
            "\"Finding issues is only half the job—we also arm SOC and DevOps teams. "
            "Opening the Defender Playbook gives the blast radius, a ready-to-copy Sigma rule "
            "to alert on unauthorized /scriptText access, and the exact fix in init-hardened.groovy.\""
        ),
        "action": {
            "theme": "light",
            "view": "killchain",
            "playbookId": "CICD-02",
        },
    },
    {
        "id": 5,
        "title": "Triage-Ready Vulnerability Explorer (Zero Truncation)",
        "duration": "45 s",
        "function_summary": (
            "Complete inventory (/api/findings) across Gitleaks, Semgrep, and Trivy with "
            "zero truncation, Before/After toggle, severity & fixable (FixedVersion) filters, and secret masking."
        ),
        "pitch": (
            "\"Unlike dashboards that silently truncate results, this explorer exposes 100% "
            "of findings. Your team can filter by severity and fixability (FixedVersion present) "
            "to prioritize patching immediately, and all Gitleaks secrets are masked server-side.\""
        ),
        "action": {
            "theme": "light",
            "closeDrawer": True,
            "view": "findings",
            "findingsPhase": "before",
            "fixable": "yes",
            "scrollTop": True,
        },
    },
    {
        "id": 6,
        "title": "Live Remediation Diffs (Before / After)",
        "duration": "45 s",
        "function_summary": (
            "Live unified diffs (/api/diffs via difflib) comparing vulnerable vs hardened "
            "versions of app.py, Dockerfile, requirements.txt, Jenkinsfile, and Groovy RBAC."
        ),
        "pitch": (
            "\"For developers, the Remediation Diffs tab computes exact before-and-after diffs "
            "directly from the repo: parameterized SQL queries, shell-free IP validation, "
            "multi-stage non-root Alpine Dockerfile, and least-privilege Jenkins RBAC.\""
        ),
        "action": {
            "theme": "light",
            "closeDrawer": True,
            "view": "diffs",
            "diffKey": "app_py",
            "scrollTop": True,
        },
    },
    {
        "id": 7,
        "title": "Dark Mode & Wrap-Up",
        "duration": "20 s",
        "function_summary": (
            "Light/Dark theme toggle persisted in localStorage, tailored for SOC screens "
            "and conference room projectors."
        ),
        "pitch": (
            "\"Finally, the workbench includes a high-contrast dark mode designed for SOC "
            "displays and big-screen demos. The entire lab is 100% reproducible via Docker Compose "
            "and our Makefile. Any questions, or would you like to inspect a specific scenario?\""
        ),
        "action": {
            "theme": "dark",
            "closeDrawer": True,
            "view": "killchain",
            "scrollTop": True,
        },
    },
]


class McpStdioClient:
    """Minimal zero-dependency MCP JSON-RPC 2.0 client over stdio."""

    def __init__(self, command):
        self.command = command
        self.proc = None
        self._next_id = 1

    def start(self):
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ci-lab-demo-presenter", "version": "1.0.0"},
            },
        )
        self.notify("notifications/initialized", {})

    def _send(self, payload):
        if not self.proc or not self.proc.stdin:
            raise RuntimeError("MCP process is not running")
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def request(self, method, params=None):
        req_id = self._next_id
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"MCP server closed unexpectedly. stderr:\n{err[:400]}")
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if data.get("id") == req_id:
                if "error" in data:
                    raise RuntimeError(f"MCP error: {data['error']}")
                return data.get("result", {})

    def call_tool(self, name, arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        if isinstance(result, dict) and result.get("isError"):
            texts = [c.get("text", "") for c in result.get("content", []) if isinstance(c, dict)]
            raise RuntimeError(f"MCP tool '{name}' failed: {' '.join(texts).strip()}")
        return result

    def close(self):
        if not self.proc:
            return
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.proc = None


def extract_page_id(tool_result, url=""):
    """Extract numeric pageId from chrome-devtools-mcp new_page/list_pages output."""
    texts = []
    if isinstance(tool_result, dict):
        for item in tool_result.get("content", []):
            if isinstance(item, dict) and item.get("text"):
                texts.append(str(item["text"]))
    blob = "\n".join(texts)
    # Typical format: "1: http://127.0.0.1:8090/ [selected]"
    lines = [ln.strip() for ln in blob.splitlines() if ln.strip()]
    base = url.rstrip("/")
    if base:
        for ln in reversed(lines):
            m = re.match(r"^(\d+):\s+(\S+)", ln)
            if m and base in m.group(2):
                return int(m.group(1))
    for ln in reversed(lines):
        m = re.match(r"^(\d+):\s+\S+", ln)
        if m and "[selected]" in ln:
            return int(m.group(1))
    for ln in reversed(lines):
        m = re.match(r"^(\d+):\s+\S+", ln)
        if m:
            return int(m.group(1))
    m_any = re.search(r"pageId[\"']?\s*[:=]\s*(\d+)", blob)
    if m_any:
        return int(m_any.group(1))
    return 1


def build_demo_eval_script(step):
    """Build the JS arrow function passed to chrome-devtools-mcp evaluate_script."""
    payload = json.dumps(step["action"], ensure_ascii=False)
    return f"async () => window.__demoGo ? await window.__demoGo({payload}) : 'missing-hook'"


def read_key():
    """Read a single keypress (including ANSI arrow escape sequences) from stdin."""
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = os.read(fd, 1)
        if ch == b"\x1b":
            seq = os.read(fd, 2)
            if seq == b"[C":
                return "RIGHT"
            if seq == b"[D":
                return "LEFT"
            return "ESC"
        if ch in (b"\x03", b"q", b"Q"):
            return "QUIT"
        if ch in (b" ", b"\r", b"\n"):
            return "RIGHT"
        return ch.decode("utf-8", errors="ignore")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def render_cue_card(step, total, mcp_status):
    """Print a clean presenter cue card in the terminal."""
    sys.stdout.write("\033[2J\033[H")
    bar = "=" * 72
    print(bar)
    print(f"  CLIENT SHOWCASE  |  Step {step['id']}/{total} ({step['duration']})  |  {mcp_status}")
    print(bar)
    print(f"\n  {step['title']}\n")
    print("  [What this feature does]")
    print(f"  {step['function_summary']}\n")
    print("  [What to say to the client]")
    print(f"  {step['pitch']}\n")
    print("-" * 72)
    print("  [<-] Prev   [-> / Space] Next   [1-7] Jump to step   [r] Resync   [q] Quit")
    print("-" * 72)
    sys.stdout.flush()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Drive the Purple-Team Workbench via chrome-devtools-mcp using arrow keys."
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8090/",
        help="Local workbench URL (default: http://127.0.0.1:8090/)",
    )
    parser.add_argument(
        "--mcp-cmd",
        default="npx -y chrome-devtools-mcp@latest",
        help="MCP server command (default: 'npx -y chrome-devtools-mcp@latest')",
    )
    parser.add_argument(
        "--browser-url",
        default="",
        help="Optional existing Chrome debug URL (e.g. http://127.0.0.1:9222)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show interactive speaker cue cards in terminal without launching Chrome/MCP",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all demo steps and exit",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.list:
        for s in DEMO_STEPS:
            print(f"{s['id']}. [{s['duration']}] {s['title']} — {s['function_summary']}")
        return 0

    client = None
    page_id = None
    mcp_status = "Dry-Run Mode (terminal only)"

    if not args.dry_run:
        cmd = shlex.split(args.mcp_cmd)
        if args.browser_url:
            cmd.extend(["--browserUrl", args.browser_url])
        print(f"[*] Starting MCP server: {' '.join(cmd)}")
        client = McpStdioClient(cmd)
        try:
            client.start()
            print(f"[*] Opening {args.url} via MCP (new_page)...")
            res = client.call_tool("new_page", {"url": args.url})
            page_id = extract_page_id(res, args.url)
            if page_id is None:
                pages_res = client.call_tool("list_pages", {})
                page_id = extract_page_id(pages_res, args.url)
            mcp_status = f"MCP Chrome connected (pageId={page_id})"
        except Exception as exc:
            print(f"[!] Failed to initialize chrome-devtools-mcp: {exc}", file=sys.stderr)
            print("[*] Tip: retry with --dry-run or verify npx/Chrome is installed.")
            client.close()
            return 1

    idx = 0
    total = len(DEMO_STEPS)
    try:
        while True:
            step = DEMO_STEPS[idx]
            if client:
                try:
                    client.call_tool(
                        "evaluate_script",
                        {
                            "pageId": page_id,
                            "function": build_demo_eval_script(step),
                        },
                    )
                    mcp_status = f"MCP Chrome synced (pageId={page_id})"
                except Exception as exc:
                    mcp_status = f"MCP error: {str(exc)[:48]}"

            render_cue_card(step, total, mcp_status)
            key = read_key()
            if key == "QUIT":
                break
            if key == "RIGHT":
                idx = (idx + 1) % total
            elif key == "LEFT":
                idx = (idx - 1) % total
            elif key in ("r", "R"):
                continue
            elif key.isdigit() and 1 <= int(key) <= total:
                idx = int(key) - 1
    finally:
        if client:
            client.close()
        print("\n[*] Showcase finished.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
