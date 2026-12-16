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
