#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1

host_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m -l "$1" 2>/dev/null || cygpath -m "$1"
  else
    printf '%s' "$1"
  fi
}

PHASE="${1:-before}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/evidence/${PHASE}"
mkdir -p "${OUT_DIR}"

if [[ "${PHASE}" == "before" ]]; then
  BRANCH="main"
  APP_DIR="${ROOT_DIR}/app/vulnerable"
  IMG_TAG="lab/flask-shop:vulnerable"
  JENKINS_CTN="lab-jenkins-vuln"
  DEV_PASS="dev123"
elif [[ "${PHASE}" == "after" ]]; then
  BRANCH="hardened"
  APP_DIR="${ROOT_DIR}/app/hardened"
  IMG_TAG="lab/flask-shop:hardened"
  JENKINS_CTN="lab-jenkins-hardened"
  DEV_PASS="Dev#LeastPriv!2026"
else
  echo "[!] Invalid phase '${PHASE}' (expected 'before' or 'after')" >&2
  exit 1
fi

echo "=== [AUDIT: ${PHASE}] Target branch=${BRANCH}, image=${IMG_TAG} ==="

# Clone target branch from Gitea into a project-local temp dir so Docker Desktop
# on Windows can bind-mount it reliably (avoids %TEMP% 8.3 short paths).
SCAN_TMP="$(mktemp -d "${ROOT_DIR}/.scan-tmp.XXXXXX")"
trap 'rm -rf "${SCAN_TMP}"' EXIT
if ! git clone --branch "${BRANCH}" --single-branch \
  "http://localhost:3030/labadmin/flask-shop.git" "${SCAN_TMP}/repo" >/dev/null; then
  echo "[!] Failed to clone branch '${BRANCH}' from Gitea" >&2
  exit 1
fi
if [[ ! -d "${SCAN_TMP}/repo/.git" ]]; then
  echo "[!] Cloned repository is missing .git directory at ${SCAN_TMP}/repo" >&2
  exit 1
fi

require_output() {
  local file="$1" label="$2"
  if [[ ! -s "${file}" ]]; then
    echo "[!] ${label} failed: ${file} is missing or empty" >&2
    exit 1
  fi
}

HOST_REPO="$(host_path "${SCAN_TMP}/repo")"
HOST_OUT="$(host_path "${OUT_DIR}")"

echo "[1-3/5] Running Gitleaks, Semgrep, and Trivy FS in parallel..."
rm -f "${OUT_DIR}/gitleaks.json" "${OUT_DIR}/semgrep.json" "${OUT_DIR}/trivy-fs.json" "${OUT_DIR}/trivy-image.json" "${OUT_DIR}/posture.json"
docker run --rm \
  -e GIT_CONFIG_COUNT=1 \
  -e GIT_CONFIG_KEY_0=safe.directory \
  -e GIT_CONFIG_VALUE_0='*' \
  -v "${HOST_REPO}:/repo:ro" -v "${HOST_OUT}:/out" \
  zricethezav/gitleaks:latest detect --source=/repo \
  --report-format=json --report-path=/out/gitleaks.json \
  --exit-code=0 >/dev/null &
PID_GITLEAKS=$!

docker run --rm -v "${HOST_REPO}:/src:ro" -v "${HOST_OUT}:/out" \
  semgrep/semgrep:latest semgrep --config=p/python --config=p/flask \
  --json --output=/out/semgrep.json /src >/dev/null &
PID_SEMGREP=$!

docker run --rm -v trivy-cache:/root/.cache -v "${HOST_REPO}:/src:ro" -v "${HOST_OUT}:/out" \
  aquasec/trivy:latest fs --scanners vuln --db-repository public.ecr.aws/aquasecurity/trivy-db:2 \
  --format json --output /out/trivy-fs.json /src &
PID_TRIVY_FS=$!

wait "${PID_GITLEAKS}"
wait "${PID_SEMGREP}"
wait "${PID_TRIVY_FS}"
require_output "${OUT_DIR}/gitleaks.json" "Gitleaks"
require_output "${OUT_DIR}/semgrep.json" "Semgrep"
require_output "${OUT_DIR}/trivy-fs.json" "Trivy FS"

echo "[4/5] Building & scanning Docker image with Trivy..."
docker build -q -t "${IMG_TAG}" "${APP_DIR}" >/dev/null
docker run --rm -v trivy-cache:/root/.cache -v /var/run/docker.sock:/var/run/docker.sock -v "${HOST_OUT}:/out" \
  aquasec/trivy:latest image --scanners vuln --db-repository public.ecr.aws/aquasecurity/trivy-db:2 \
  --format json --output /out/trivy-image.json "${IMG_TAG}"
require_output "${OUT_DIR}/trivy-image.json" "Trivy Image"

echo "[5/5] Auditing RBAC, tokens & service posture..."
if [[ "$(docker inspect -f '{{.State.Running}}' "${JENKINS_CTN}" 2>/dev/null || true)" != "true" ]]; then
  echo "[!] Posture check failed: container ${JENKINS_CTN} is not running" >&2
  exit 1
fi
REG_ANON_CODE="$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5050/v2/_catalog || true)"
JENKINS_ANON_CODE="$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8085/api/json || true)"
DEV_SCRIPT_CODE="$(curl -s -o /dev/null -w '%{http_code}' -u "dev-user:${DEV_PASS}" http://localhost:8085/scriptText || true)"
if [[ "${REG_ANON_CODE}" == "000" || "${JENKINS_ANON_CODE}" == "000" || "${DEV_SCRIPT_CODE}" == "000" ]]; then
  echo "[!] Posture check failed: unreachable service (registry=${REG_ANON_CODE}, jenkins=${JENKINS_ANON_CODE}, scriptText=${DEV_SCRIPT_CODE})" >&2
  exit 1
fi
if docker inspect "${JENKINS_CTN}" | grep -q "/var/run/docker.sock"; then
  DOCKER_SOCK_MOUNTED="true"
else
  DOCKER_SOCK_MOUNTED="false"
fi

cat > "${OUT_DIR}/posture.json" <<EOF
{
  "phase": "${PHASE}",
  "registry_anonymous_http": $((10#${REG_ANON_CODE:-0})),
  "jenkins_anonymous_api_http": $((10#${JENKINS_ANON_CODE:-0})),
  "jenkins_dev_script_console_http": $((10#${DEV_SCRIPT_CODE:-0})),
  "jenkins_docker_sock_mounted": ${DOCKER_SOCK_MOUNTED}
}
EOF

echo "[+] Audit (${PHASE}) saved to ${OUT_DIR}/"
