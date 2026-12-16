# Preuves & Traces d'Exécution (Avant / Après Durcissement)

## 1. Tableau comparatif mesuré (`make compare`)

| Métrique / Contrôle | Avant (Vulnérable) | Après (Durci) | Évolution |
| --- | :---: | :---: | :---: |
| Secrets exposés (Gitleaks) | 1 | 0 | **-100 %** |
| Alertes SAST (Semgrep) | 7 | 0 | **-100 %** |
| CVEs Dépendances Crit/High (Trivy FS) | 12 | 6 | **-50 %** |
| CVEs Dépendances Total (Trivy FS) | 33 | 16 | **-51,5 %** |
| CVEs Image Docker Crit/High (Trivy) | 432 | 67 | **-84,5 %** |
| CVEs Image Docker Total (Trivy) | 1144 | 256 | **-77,6 %** |
| Scénario 1 : Fuite de secrets | `VULNERABLE` | `BLOCKED` | Remédié |
| Scénario 2 : Abus RBAC / Script Console | `VULNERABLE` | `BLOCKED` | Remédié |
| Scénario 3 : Exposition `docker.sock` | `VULNERABLE` | `BLOCKED` | Remédié |
| Scénario 4 : Registry anonyme | `VULNERABLE` | `BLOCKED` | Remédié |

## 2. Traces des 4 contrôles Avant (`make attacks-before`)

```text
=== [SECURITY CONTROL VERIFICATION: before] ===
[Check 1 - Secrets] VULNERABLE: 1 secret(s) exposed in branch main
[Check 2 - RBAC] VULNERABLE: dev-user can reach Script Console endpoint (HTTP 200)
[Check 3 - Isolation] VULNERABLE: /var/run/docker.sock is mounted and accessible inside lab-jenkins-vuln
[Check 4 - Registry] VULNERABLE: Anonymous access allowed on local Docker Registry (HTTP 200)
```

## 3. Traces des 4 contrôles Après (`make attacks-after`)

```text
=== [SECURITY CONTROL VERIFICATION: after] ===
[Check 1 - Secrets] BLOCKED: 0 secrets detected in branch hardened
[Check 2 - RBAC] BLOCKED: dev-user denied Script Console access (HTTP 403 / denied)
[Check 3 - Isolation] BLOCKED: /var/run/docker.sock is NOT mounted in lab-jenkins-hardened (isolated non-root container)
[Check 4 - Registry] BLOCKED: Authentication enforced on local Docker Registry (HTTP 401)
```

## 4. Fichiers de preuves générés localement

Tous les rapports bruts JSON sont générés automatiquement dans `evidence/before/` et `evidence/after/` :
- `gitleaks.json`
- `semgrep.json`
- `trivy-fs.json`
- `trivy-image.json`
- `posture.json`
- `checks/summary.json`
