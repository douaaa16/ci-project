#!/usr/bin/env bash
set -euo pipefail

PHASE="${1:-before}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/evidence/${PHASE}"
mkdir -p "${OUT_DIR}"

if [[ "${PHASE}" == "before" ]]; then
  BRANCH="main"
  APP_DIR="${ROOT_DIR}/app/vulnerable"
  IMG_TAG="lab/flask-shop:vulnerable"
  JENKINS_PASS="admin123"
  DEV_PASS="dev123"
else
  BRANCH="hardened"
  APP_DIR="${ROOT_DIR}/app/hardened"
  IMG_TAG="lab/flask-shop:hardened"
  JENKINS_PASS="Adm1n#Hardened!2026"
  DEV_PASS="Dev#LeastPriv!2026"
fi

echo "=== [AUDIT: ${PHASE}] Target branch=${BRANCH}, image=${IMG_TAG} ==="

# Clone target branch from Gitea into a temp dir for authentic repo scanning
SCAN_TMP="$(mktemp -d)"
trap 'rm -rf "${SCAN_TMP}"' EXIT
git clone --branch "${BRANCH}" --single-branch \
  "http://localhost:3030/labadmin/flask-shop.git" "${SCAN_TMP}/repo" >/dev/null 2>&1

echo "[1/5] Running Gitleaks (secrets detection)..."
docker run --rm -v "${SCAN_TMP}/repo:/repo:ro" -v "${OUT_DIR}:/out" \
  zricethezav/gitleaks:latest detect --source=/repo \
  --report-format=json --report-path=/out/gitleaks.json \
  --exit-code=0 >/dev/null 2>&1 || true

echo "[2/5] Running Semgrep (SAST)..."
docker run --rm -v "${SCAN_TMP}/repo:/src:ro" -v "${OUT_DIR}:/out" \
  semgrep/semgrep:latest semgrep --config=p/python --config=p/flask \
  --json --output=/out/semgrep.json /src >/dev/null 2>&1 || true

echo "[3/5] Running Trivy FS (dependency SCA)..."
  docker run --rm -v trivy-cache:/root/.cache -v "${SCAN_TMP}/repo:/src:ro" -v "${OUT_DIR}:/out" \
    aquasec/trivy:latest fs --db-repository public.ecr.aws/aquasecurity/trivy-db:2 --format json --output /out/trivy-fs.json /src || true

echo "[4/5] Building & scanning Docker image with Trivy..."
docker build -q -t "${IMG_TAG}" "${APP_DIR}" >/dev/null
docker run --rm -v trivy-cache:/root/.cache -v /var/run/docker.sock:/var/run/docker.sock -v "${OUT_DIR}:/out" \
  aquasec/trivy:latest image --db-repository public.ecr.aws/aquasecurity/trivy-db:2 --format json --output /out/trivy-image.json "${IMG_TAG}" || true

echo "[5/5] Auditing RBAC, tokens & service posture..."
REG_ANON_CODE="$(curl -s -o /dev/null -w '%{http_code}' http://localhost:5050/v2/_catalog || echo 000)"
JENKINS_ANON_CODE="$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8085/api/json || echo 000)"
DEV_SCRIPT_CODE="$(curl -s -o /dev/null -w '%{http_code}' -u "dev-user:${DEV_PASS}" http://localhost:8085/scriptText || echo 000)"
if docker inspect "lab-jenkins-${PHASE/before/vuln}" 2>/dev/null | grep -q "/var/run/docker.sock"; then
  DOCKER_SOCK_MOUNTED="true"
elif docker inspect "lab-jenkins-${PHASE/after/hardened}" 2>/dev/null | grep -q "/var/run/docker.sock"; then
  DOCKER_SOCK_MOUNTED="true"
else
  DOCKER_SOCK_MOUNTED="false"
fi

cat > "${OUT_DIR}/posture.json" <<EOF
{
  "phase": "${PHASE}",
  "registry_anonymous_http": ${REG_ANON_CODE},
  "jenkins_anonymous_api_http": ${JENKINS_ANON_CODE},
  "jenkins_dev_script_console_http": ${DEV_SCRIPT_CODE},
  "jenkins_docker_sock_mounted": ${DOCKER_SOCK_MOUNTED}
}
EOF

echo "[+] Audit (${PHASE}) saved to ${OUT_DIR}/"
