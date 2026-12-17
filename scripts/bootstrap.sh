#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GITEA_URL="${GITEA_URL:-http://localhost:3030}"
GITEA_ADMIN="labadmin"
GITEA_PASS="LabAdmin2026!"
GITEA_EMAIL="labadmin@devsecops.local"
REPO_NAME="flask-shop"

echo "[*] Generating htpasswd for hardened registry..."
mkdir -p "${ROOT_DIR}/infra/registry/auth"
docker run --rm --entrypoint htpasswd httpd:2-alpine -Bbn ci-deployer "HardenedReg#2026" \
  > "${ROOT_DIR}/infra/registry/auth/htpasswd"

echo "[*] Waiting for Gitea to be ready..."
GITEA_READY=0
for i in $(seq 1 40); do
  if curl -fsS "${GITEA_URL}/api/v1/version" >/dev/null 2>&1; then
    GITEA_READY=1
    break
  fi
  sleep 2
done
if [[ "${GITEA_READY}" -ne 1 ]]; then
  echo "[!] Gitea did not become ready at ${GITEA_URL}" >&2
  exit 1
fi

echo "[*] Creating Gitea admin user (idempotent)..."
docker exec -u git lab-gitea gitea admin user create \
  --username "${GITEA_ADMIN}" \
  --password "${GITEA_PASS}" \
  --email "${GITEA_EMAIL}" \
  --admin --must-change-password=false 2>/dev/null || true

echo "[*] Creating Gitea repository ${REPO_NAME} (idempotent)..."
curl -fsS -X POST "${GITEA_URL}/api/v1/user/repos" \
  -u "${GITEA_ADMIN}:${GITEA_PASS}" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"${REPO_NAME}\",\"private\":false,\"auto_init\":false}" >/dev/null 2>&1 || true

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

echo "[*] Preparing local Git repo with 'main' (vulnerable) and 'hardened' branches..."
cd "${WORK_TMP}"
git init -b main
git config user.name "Lab Admin"
git config user.email "${GITEA_EMAIL}"

cp -r "${ROOT_DIR}/app/vulnerable/." .

# Inject synthetic lab secrets dynamically so Gitleaks detects them in the lab repo
# without storing real-looking secret patterns in the host workspace source.
P1="AKIA"
P2="IOSFODNN7"
P3="LABFAKE"
cat > .env.bak <<EOF
AWS_ACCESS_KEY_ID=${P1}${P2}${P3}
DATABASE_URL=postgres://admin:SuperSecretLabPass2026@db.internal:5432/shop
EOF

git add -A
git commit -m "feat: initial vulnerable flask-shop app and CI pipeline"

git checkout --orphan hardened
git rm -rf . >/dev/null 2>&1 || true
cp -r "${ROOT_DIR}/app/hardened/." .
git add -A
git commit -m "sec: hardened flask-shop app and DevSecOps pipeline"

REMOTE_URL="${GITEA_URL/http:\/\//http://${GITEA_ADMIN}:${GITEA_PASS}@}/${GITEA_ADMIN}/${REPO_NAME}.git"
git remote add origin "${REMOTE_URL}"
git push -f origin main
git push -f origin hardened

echo "[+] Bootstrap complete! Repo available at ${GITEA_URL}/${GITEA_ADMIN}/${REPO_NAME}"
