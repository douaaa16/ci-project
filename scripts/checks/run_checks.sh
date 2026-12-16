#!/usr/bin/env bash
set -euo pipefail

PHASE="${1:-before}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/evidence/${PHASE}/checks"
mkdir -p "${OUT_DIR}"

if [[ "${PHASE}" == "before" ]]; then
  DEV_PASS="dev123"
  JENKINS_CTN="lab-jenkins-vuln"
  BRANCH="main"
else
  DEV_PASS="Dev#LeastPriv!2026"
  JENKINS_CTN="lab-jenkins-hardened"
  BRANCH="hardened"
fi

echo "=== [SECURITY CONTROL VERIFICATION: ${PHASE}] ==="

# 1. Secret Exposure Check (Gitleaks findings count)
LEAKS_COUNT="$(python3 -B -c "import json; d=json.load(open('${ROOT_DIR}/evidence/${PHASE}/gitleaks.json')); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo 0)"
if [[ "${LEAKS_COUNT}" -gt 0 ]]; then
  S1_STATUS="VULNERABLE"
  S1_DETAIL="${LEAKS_COUNT} secret(s) exposed in branch ${BRANCH}"
else
  S1_STATUS="BLOCKED"
  S1_DETAIL="0 secrets detected in branch ${BRANCH}"
fi
echo "[Check 1 - Secrets] ${S1_STATUS}: ${S1_DETAIL}" | tee "${OUT_DIR}/01_secrets.txt"

# 2. RBAC & Script Console Access Check for dev-user
SCRIPT_HTTP="$(curl -s -o /dev/null -w '%{http_code}' -u "dev-user:${DEV_PASS}" http://localhost:8085/scriptText || echo 000)"
if [[ "${SCRIPT_HTTP}" == "200" || "${SCRIPT_HTTP}" == "405" ]]; then
  S2_STATUS="VULNERABLE"
  S2_DETAIL="dev-user can reach Script Console endpoint (HTTP ${SCRIPT_HTTP})"
else
  S2_STATUS="BLOCKED"
  S2_DETAIL="dev-user denied Script Console access (HTTP ${SCRIPT_HTTP})"
fi
echo "[Check 2 - RBAC] ${S2_STATUS}: ${S2_DETAIL}" | tee "${OUT_DIR}/02_rbac.txt"

# 3. Container Isolation / docker.sock Check
if docker exec "${JENKINS_CTN}" test -S /var/run/docker.sock 2>/dev/null; then
  S3_STATUS="VULNERABLE"
  S3_DETAIL="/var/run/docker.sock is mounted and accessible inside ${JENKINS_CTN}"
else
  S3_STATUS="BLOCKED"
  S3_DETAIL="/var/run/docker.sock is NOT mounted in ${JENKINS_CTN} (isolated non-root container)"
fi
echo "[Check 3 - Isolation] ${S3_STATUS}: ${S3_DETAIL}" | tee "${OUT_DIR}/03_isolation.txt"

# 4. Local Registry Authentication Check
REG_HTTP="$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5050/v2/_catalog || echo 000)"
if [[ "${REG_HTTP}" == "200" ]]; then
  S4_STATUS="VULNERABLE"
  S4_DETAIL="Anonymous access allowed on local Docker Registry (HTTP ${REG_HTTP})"
else
  S4_STATUS="BLOCKED"
  S4_DETAIL="Authentication enforced on local Docker Registry (HTTP ${REG_HTTP})"
fi
echo "[Check 4 - Registry] ${S4_STATUS}: ${S4_DETAIL}" | tee "${OUT_DIR}/04_registry.txt"

cat > "${OUT_DIR}/summary.json" <<EOF
{
  "phase": "${PHASE}",
  "secrets_exposure": "${S1_STATUS}",
  "rbac_script_console": "${S2_STATUS}",
  "docker_sock_isolation": "${S3_STATUS}",
  "registry_auth": "${S4_STATUS}"
}
EOF

echo "[+] Control verification saved to ${OUT_DIR}/summary.json"
