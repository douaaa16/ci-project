# Documentation Technique — Architecture du Laboratoire DevSecOps

## 1. Vue d'ensemble

Le laboratoire reproduit une chaîne CI/CD complète sous Docker Compose avec deux profils mutuellement exclusifs :
- **`vulnerable`** : reproduit une infrastructure CI/CD mal configurée (secrets exposés, RBAC permissif, `docker.sock` monté en root, Registry anonyme, pipeline sans contrôles de sécurité).
- **`hardened`** : applique les bonnes pratiques DevSecOps (JCasC moindre privilège, conteneur Jenkins non-root sans `docker.sock`, Registry authentifié `htpasswd`, application Flask corrigée, pipeline avec quality gates Gitleaks, Semgrep et Trivy).

```mermaid
flowchart LR
    Gitea["Gitea (:3000)\nDépôt flask-shop\nBranches: main / hardened"] --> Jenkins["Jenkins (:8080)\nJCasC + Pipeline"]
    Jenkins --> Registry["Docker Registry (:5000)\nAvant: anonyme\nAprès: htpasswd"]
    Jenkins --> Gates["Outils DevSecOps\nGitleaks / Semgrep / Trivy"]
```

## 2. Services & Ports

| Service | Image | Port hôte | Profil `vulnerable` | Profil `hardened` |
| --- | --- | :---: | --- | --- |
| Gitea | `gitea/gitea:1.22` | `3000` | Dépôt `flask-shop` (`main`) | Dépôt `flask-shop` (`hardened`) |
| Jenkins | Custom (`jenkins:lts-jdk17`) | `8080` | `root`, `docker.sock`, `loggedInUsersCanDoAnything` | `1000:1000`, `cap_drop: ALL`, sans `docker.sock`, `projectMatrix` |
| Registry | `registry:2` | `5000` | Accès anonyme ouvert | Authentification `htpasswd` |

## 3. Procédure de reproduction

```bash
# 1. Démarrer le laboratoire vulnérable et initialiser Gitea
make up-vuln
make bootstrap

# 2. Exécuter l'audit initial (Gitleaks, Semgrep, Trivy, posture) et les 4 vérifications
make audit-before
make attacks-before

# 3. Basculer vers le laboratoire durci et relancer l'audit
make up-hardened
make audit-after
make attacks-after

# 4. Générer le tableau comparatif Avant / Après (Markdown + LaTeX) et compiler les PDF
make compare
make pdf
```

## 4. Structure du dépôt

- `docker-compose.yml` : orchestration des profils `vulnerable` et `hardened`.
- `infra/jenkins/` : Dockerfile Jenkins, `plugins.txt`, `casc-vulnerable.yaml`, `casc-hardened.yaml`.
- `app/vulnerable/` & `app/hardened/` : application web Flask, `requirements.txt`, `Dockerfile`, `Jenkinsfile`.
- `scripts/bootstrap.sh` : initialisation automatique de Gitea et génération de `htpasswd`.
- `scripts/audit.sh` : exécution automatisée de Gitleaks, Semgrep, Trivy FS/Image et audit RBAC.
- `scripts/checks/run_checks.sh` : vérification des 4 scénarios de sécurité (Avant vs Après).
- `scripts/compare.py` : agrégation JSON et génération des tableaux comparatifs.
- `report/rapport.tex` & `slides/presentation.tex` : livrables LaTeX compilables en PDF.
