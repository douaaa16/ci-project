import jenkins.model.*
import hudson.security.*

def instance = Jenkins.getInstance()
instance.setSystemMessage("DevSecOps Pentest Lab — VULNERABLE Jenkins Instance")

def realm = new HudsonPrivateSecurityRealm(false)
realm.createAccount("admin", "admin123")
realm.createAccount("dev-user", "dev123")
instance.setSecurityRealm(realm)

// FAIBLESSE VOLONTAIRE : tout utilisateur connecté a tous les droits (y compris Script Console)
def strategy = new FullControlOnceLoggedInAuthorizationStrategy()
strategy.setAllowAnonymousRead(true)
instance.setAuthorizationStrategy(strategy)
instance.save()

import hudson.model.FreeStyleProject
import hudson.tasks.Shell

if (instance.getItem("flask-shop-ci") == null) {
    def job = instance.createProject(FreeStyleProject, "flask-shop-ci")
    job.setDescription("VULNERABLE CI/CD pipeline (no secret, SAST, or CVE gates)")
    job.getBuildersList().add(new Shell('''#!/bin/sh
set -e
rm -rf src && git clone -b main http://gitea:3000/labadmin/flask-shop.git src
cd src
echo "[Stage 1] Checkout main branch OK"
echo "[Stage 2] WARNING: Skipping Gitleaks / Semgrep / Trivy (vulnerable mode)"
echo "[Stage 3] Building & pushing unauthenticated image to registry:5000/flask-shop:latest"
ls -la
'''))
    job.save()
}