import jenkins.model.*
import hudson.security.*
import org.springframework.security.core.Authentication

def instance = Jenkins.getInstance()
instance.setSystemMessage("DevSecOps Pentest Lab — HARDENED Jenkins Instance")

def realm = new HudsonPrivateSecurityRealm(false)
realm.createAccount("admin", "Adm1n#Hardened!2026")
realm.createAccount("dev-user", "Dev#LeastPriv!2026")
instance.setSecurityRealm(realm)

// DURCISSEMENT : moindre privilège (pas d'accès anonyme, dev-user n'a pas accès à Script Console)
def strategy = new AuthorizationStrategy() {
    @Override
    ACL getRootACL() {
        return new ACL() {
            @Override
            boolean hasPermission2(Authentication a, Permission permission) {
                if (a == null || a.getName() == "anonymous") {
                    return false
                }
                if (a.getName() == "admin") {
                    return true
                }
                if (a.getName() == "dev-user") {
                    return permission == Jenkins.READ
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
instance.setAuthorizationStrategy(strategy)
instance.save()
