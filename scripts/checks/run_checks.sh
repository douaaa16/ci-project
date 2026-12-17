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
elif [[ "${PHASE}" == "after" ]]; then
  DEV_PASS="Dev#LeastPriv!2026"
  JENKINS_CTN="lab-jenkins-hardened"
  BRANCH="hardened"
else
  echo "[!] Invalid phase '${PHASE}' (expected 'before' or 'after')" >&2
  exit 1
fi

PYTHON_BIN="${PYTHON:-$(command -v python3 || command -v python)}"
EXIT_CODE=0
echo "=== [SECURITY CONTROL VERIFICATION: ${PHASE}] ==="

# 1. Secret Exposure Check (Gitleaks findings count)
GITLEAKS_FILE="${ROOT_DIR}/evidence/${PHASE}/gitleaks.json"
if [[ ! -s "${GITLEAKS_FILE}" ]]; then
  S1_STATUS="ERROR"
  S1_DETAIL="Missing ${GITLEAKS_FILE} (run 'make audit-${PHASE}' first)"
  EXIT_CODE=1
elif ! LEAKS_COUNT="$("${PYTHON_BIN}" -B -c "import json,sys; d=json.load(open(sys.argv[1])); assert isinstance(d,list); print(len(d))" "${GITLEAKS_FILE}" 2>/dev/null)"; then
  S1_STATUS="ERROR"
  S1_DETAIL="Invalid JSON in ${GITLEAKS_FILE}"
  EXIT_CODE=1
elif [[ "${LEAKS_COUNT}" -gt 0 ]]; then
  S1_STATUS="VULNERABLE"
  S1_DETAIL="${LEAKS_COUNT} secret(s) exposed in branch ${BRANCH}"
else
  S1_STATUS="BLOCKED"
  S1_DETAIL="0 secrets detected in branch ${BRANCH}"
fi
echo "[Check 1 - Secrets] ${S1_STATUS}: ${S1_DETAIL}" | tee "${OUT_DIR}/01_secrets.txt"

# 2. RBAC & Script Console Access Check for dev-user
SCRIPT_HTTP="$(curl -s -o /dev/null -w '%{http_code}' -u "dev-user:${DEV_PASS}" http://localhost:8085/scriptText || true)"
if [[ "${SCRIPT_HTTP}" == "200" || "${SCRIPT_HTTP}" == "405" ]]; then
  S2_STATUS="VULNERABLE"
  S2_DETAIL="dev-user can reach Script Console endpoint (HTTP ${SCRIPT_HTTP})"
elif [[ "${SCRIPT_HTTP}" == "403" ]]; then
  S2_STATUS="BLOCKED"
  S2_DETAIL="dev-user denied Script Console access (HTTP ${SCRIPT_HTTP})"
elif [[ "${SCRIPT_HTTP}" == "401" ]]; then
  S2_STATUS="ERROR"
  S2_DETAIL="Authentication failed for dev-user on /scriptText (HTTP 401 — check active profile/credentials)"
  EXIT_CODE=1
else
  S2_STATUS="ERROR"
  S2_DETAIL="Unexpected Jenkins response on /scriptText (HTTP ${SCRIPT_HTTP})"
  EXIT_CODE=1
fi
echo "[Check 2 - RBAC] ${S2_STATUS}: ${S2_DETAIL}" | tee "${OUT_DIR}/02_rbac.txt"

# 3. Container Isolation / docker.sock Check
if [[ "$(docker inspect -f '{{.State.Running}}' "${JENKINS_CTN}" 2>/dev/null || true)" != "true" ]]; then
  S3_STATUS="ERROR"
  S3_DETAIL="Container ${JENKINS_CTN} is not running"
  EXIT_CODE=1
elif docker exec "${JENKINS_CTN}" test -S /var/run/docker.sock 2>/dev/null; then
  S3_STATUS="VULNERABLE"
  S3_DETAIL="/var/run/docker.sock is mounted and accessible inside ${JENKINS_CTN}"
else
  S3_STATUS="BLOCKED"
  S3_DETAIL="/var/run/docker.sock is NOT mounted in ${JENKINS_CTN} (isolated non-root container)"
fi
echo "[Check 3 - Isolation] ${S3_STATUS}: ${S3_DETAIL}" | tee "${OUT_DIR}/03_isolation.txt"

# 4. Local Registry Authentication Check
REG_HTTP="$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5050/v2/_catalog || true)"
if [[ "${REG_HTTP}" == "200" ]]; then
  S4_STATUS="VULNERABLE"
  S4_DETAIL="Anonymous access allowed on local Docker Registry (HTTP ${REG_HTTP})"
elif [[ "${REG_HTTP}" == "401" || "${REG_HTTP}" == "403" ]]; then
  S4_STATUS="BLOCKED"
  S4_DETAIL="Authentication enforced on local Docker Registry (HTTP ${REG_HTTP})"
else
  S4_STATUS="ERROR"
  S4_DETAIL="Unexpected Registry response on /v2/_catalog (HTTP ${REG_HTTP})"
  EXIT_CODE=1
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
exit "${EXIT_CODE}"
