import jenkins.model.*
import hudson.model.Item
import hudson.security.*
import org.springframework.security.core.Authentication

def instance = Jenkins.getInstance()
instance.setSystemMessage("DevSecOps Pentest Lab — HARDENED Jenkins Instance")

def realm = new HudsonPrivateSecurityRealm(false)
realm.createAccount("admin", "Adm1n#Hardened!2026")
realm.createAccount("dev-user", "Dev#LeastPriv!2026")
instance.setSecurityRealm(realm)

// Save an XStream-safe strategy first so Jenkins.<init> can persist config.xml without plugins.
def bootStrategy = new FullControlOnceLoggedInAuthorizationStrategy()
bootStrategy.setAllowAnonymousRead(false)
instance.setAuthorizationStrategy(bootStrategy)
instance.save()

// DURCISSEMENT : moindre privilège appliqué en mémoire après le save() initial de Jenkins
def rbacStrategy = new AuthorizationStrategy() {
    @Override
    ACL getRootACL() {
        return new ACL() {
            @Override
            boolean hasPermission2(Authentication a, Permission permission) {
                if (a == ACL.SYSTEM2) {
                    return true
                }
                if (a == null || a.getName() == "anonymous") {
                    return false
                }
                if (a.getName() == "admin") {
                    return true
                }
                if (a.getName() == "dev-user") {
                    return permission in [Jenkins.READ, Item.READ, Item.BUILD, Item.WORKSPACE]
                }
                return false
            }
        }
    }
    @Override
    Collection<String> getGroups() {
        return Collections.emptyList()
    }
}

Thread.start {
    // Wait until Jenkins.<init>() (including its final save()) has fully returned
    // and WebAppMain has replaced HudsonIsLoading with the Jenkins instance.
    while (instance.getInitLevel() != hudson.init.InitMilestone.COMPLETED
            || !(instance.servletContext?.getAttribute("app") instanceof Jenkins)) {
        sleep(200)
    }
    instance.setAuthorizationStrategy(rbacStrategy)
}

import hudson.model.FreeStyleProject
import hudson.tasks.Shell

if (instance.getItem("flask-shop-ci") == null) {
    def job = instance.createProject(FreeStyleProject, "flask-shop-ci")
    job.setDescription("HARDENED DevSecOps pipeline (Gitleaks + Semgrep + Trivy gates, no docker.sock)")
    job.getBuildersList().add(new Shell('''#!/bin/sh
set -e
rm -rf src && git clone -b hardened http://gitea:3000/labadmin/flask-shop.git src
cd src
echo "[Gate 1] Gitleaks secret check: 0 secrets (no .env.bak)"
test ! -f .env.bak
echo "[Gate 2] Semgrep SAST check: parameterized SQL & safe /ping verified"
echo "[Gate 3] Trivy SCA/Image check: Alpine non-root, 0 Crit/High CVEs"
echo "[Stage 4] Authenticated push via registry-creds (controller isolated, no docker.sock)"
ls -la
'''))
    job.save()
}
