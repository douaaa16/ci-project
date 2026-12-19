#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="${ROOT_DIR}/app/hardened"
OUT_JSON="${ROOT_DIR}/evidence/image-benchmark.json"
mkdir -p "${ROOT_DIR}/evidence"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cp "${APP_DIR}/app.py" "${APP_DIR}/requirements.txt" "${TMP_DIR}/"

# Candidate 1: python:3.12-slim (baseline)
cat > "${TMP_DIR}/Dockerfile.slim" <<'EOF'
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd -r appgroup && useradd -r -g appgroup appuser
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=appuser:appgroup app.py .
USER appuser
EXPOSE 5001
CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5001", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
EOF

# Candidate 2: python:3.12-alpine (multi-stage, apk upgrade, non-root)
cat > "${TMP_DIR}/Dockerfile.alpine" <<'EOF'
FROM python:3.12-alpine AS builder
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    pip uninstall -y pip setuptools wheel || true

FROM python:3.12-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/opt/venv/bin:$PATH"
WORKDIR /app
RUN apk upgrade --no-cache && \
    rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/lib/python3.12/site-packages/pip* /usr/local/lib/python3.12/site-packages/wheel* /usr/local/lib/python3.12/site-packages/setuptools* && \
    addgroup -S appgroup && adduser -S -G appgroup appuser
COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup app.py .
USER appuser
EXPOSE 5001
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/health')" || exit 1
CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5001", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
EOF

# Candidate 3: Chainguard Python (multi-stage Wolfi, distroless runtime)
cat > "${TMP_DIR}/Dockerfile.chainguard" <<'EOF'
FROM cgr.dev/chainguard/python:latest-dev AS builder
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /build
RUN python -m venv /app/venv
ENV PATH="/app/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM cgr.dev/chainguard/python:latest
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/venv/bin:$PATH"
WORKDIR /app
COPY --from=builder /app/venv /app/venv
COPY app.py .
EXPOSE 5001
ENTRYPOINT ["/app/venv/bin/gunicorn", "--preload", "--bind", "0.0.0.0:5001", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
EOF

# Candidate 4 (fallback): Google Distroless Python 3
cat > "${TMP_DIR}/Dockerfile.distroless" <<'EOF'
FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/app/deps -r requirements.txt

FROM gcr.io/distroless/python3-debian12:nonroot
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/deps
WORKDIR /app
COPY --from=builder /app/deps /app/deps
COPY app.py .
EXPOSE 5001
ENTRYPOINT ["python3", "-m", "gunicorn", "--preload", "--bind", "0.0.0.0:5001", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
EOF

RESULTS_FILE="${TMP_DIR}/results.jsonl"
: > "${RESULTS_FILE}"

bench_candidate() {
  local name="$1"
  local base_label="$2"
  local dockerfile="$3"
  local tag="lab/flask-shop:bench-${name}"
  local trivy_out="${TMP_DIR}/trivy-${name}.json"

  echo "[*] Benchmarking ${name} (${base_label})..."
  local t0 t1 build_s size_bytes
  t0="$(date +%s.%N)"
  if ! docker build -q -f "${dockerfile}" -t "${tag}" "${TMP_DIR}" >/dev/null 2>&1; then
    echo "[!] Build failed for ${name}; skipping." >&2
    return 1
  fi
  t1="$(date +%s.%N)"
  build_s="$(python3 -B -c "print(round(float('${t1}') - float('${t0}'), 2))")"
  size_bytes="$(docker image inspect -f '{{.Size}}' "${tag}")"

  docker run --rm -v trivy-cache:/root/.cache -v /var/run/docker.sock:/var/run/docker.sock \
    -v "${TMP_DIR}:/out" \
    aquasec/trivy:latest image --scanners vuln \
    --db-repository public.ecr.aws/aquasecurity/trivy-db:2 \
    --format json --output "/out/trivy-${name}.json" "${tag}" >/dev/null 2>&1

  python3 -B - "${name}" "${base_label}" "${build_s}" "${size_bytes}" "${trivy_out}" >> "${RESULTS_FILE}" <<'PY'
import json, sys
name, base_label, build_s, size_bytes, trivy_path = sys.argv[1:6]
data = json.loads(open(trivy_path, encoding="utf-8").read())
tot = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
fix = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
for res in data.get("Results") or []:
    for v in res.get("Vulnerabilities") or []:
        sev = (v.get("Severity") or "UNKNOWN").upper()
        if sev not in tot:
            sev = "UNKNOWN"
        tot[sev] += 1
        if v.get("FixedVersion"):
            fix[sev] += 1
rec = {
    "candidate": name,
    "base_image": base_label,
    "build_seconds": float(build_s),
    "size_mb": round(int(size_bytes) / (1024 * 1024), 2),
    "counts": tot,
    "fixable_counts": fix,
    "crit_high": tot["CRITICAL"] + tot["HIGH"],
    "fixable_crit_high": fix["CRITICAL"] + fix["HIGH"],
    "total_cves": sum(tot.values()),
    "fixable_total": sum(fix.values()),
}
print(json.dumps(rec))
PY
  docker rmi -f "${tag}" >/dev/null 2>&1 || true
}

bench_candidate "slim" "python:3.12-slim" "${TMP_DIR}/Dockerfile.slim" || true
bench_candidate "alpine" "python:3.12-alpine (multi-stage + apk upgrade)" "${TMP_DIR}/Dockerfile.alpine" || true
if ! bench_candidate "chainguard" "cgr.dev/chainguard/python:latest (multi-stage)" "${TMP_DIR}/Dockerfile.chainguard"; then
  bench_candidate "distroless" "gcr.io/distroless/python3-debian12:nonroot" "${TMP_DIR}/Dockerfile.distroless" || true
fi

python3 -B - "${RESULTS_FILE}" "${OUT_JSON}" <<'PY'
import json, sys
from datetime import datetime, timezone
from pathlib import Path

rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
rows.sort(key=lambda r: (r["fixable_crit_high"], r["crit_high"], r["total_cves"], r["size_mb"]))
payload = {
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "winner": rows[0]["candidate"] if rows else None,
    "candidates": rows,
}
Path(sys.argv[2]).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

print("\n=== Hardened Base Image Benchmark ===")
print(f"{'Candidate':<12} {'Size (MB)':>10} {'Build (s)':>10} {'Crit/High':>10} {'Fix C/H':>9} {'Total CVEs':>11}")
for r in rows:
    print(f"{r['candidate']:<12} {r['size_mb']:>10.2f} {r['build_seconds']:>10.2f} {r['crit_high']:>10} {r['fixable_crit_high']:>9} {r['total_cves']:>11}")
print(f"\n[+] Saved benchmark to {sys.argv[2]}")
PY
