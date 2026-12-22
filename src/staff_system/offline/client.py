"""Actual scoped TLS offline device consumer and separate same-actor proofs."""
import json,re
from importlib.resources import files
from hashlib import sha256
from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
from lfc_foundation.identity import IdentityValidator,IdentityError
from lfc_foundation.permissions import ProviderPolicy,RequestScope,Resource
from lfc_foundation.security import SecretValue,TlsClientPolicy
from lfc_foundation.values import parse_id
from lfc_foundation.offline import SyncOutcome,SyncUnavailable,OfflineError
from ..domain import DomainError
from ..identity.native_staff import ANDROID_ROUTE,LEGACY_ROUTE
from .protocol import parse_lease,verify_bundle

ACTION="reg.badge.checkin"


class RegOfflineClient:
    def __init__(self,origin,tls,*,profile,native=False):
        if profile!="test" or type(tls) is not TlsClientPolicy or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",origin):
            raise DomainError("TEST_REG_OFFLINE_REQUIRED")
        if type(native) is not bool:raise DomainError("INVALID_CLIENT_LANE")
        self.native=native;self.route=ANDROID_ROUTE if native else LEGACY_ROUTE
        package=files("staff_system.offline")
        manifest_name,pin_name=("reg-android-offline-v1.json","reg-android-offline-pin.json") if native else ("reg-offline-v1.json","reg-offline-pin.json")
        raw=package.joinpath(manifest_name).read_bytes();pin=json.loads(package.joinpath(pin_name).read_bytes())
        if sha256(raw).hexdigest()!=pin["contract_sha256"]:raise DomainError("OFFLINE_CONTRACT_MISMATCH")
        self.manifest=json.loads(raw)
        self.client=ApiClient(HttpTransport(origin,tls_policy=tls),retry=RetryPolicy(attempts=1))

    def call(self,token,scope,device,command,body):
        parse_id(device)
        if type(token) is not SecretValue or command not in self.manifest["commands"] or set(body)!=set(self.manifest["commands"][command]):
            raise DomainError("OFFLINE_REQUEST_INVALID")
        value=self.client.request("POST",f"/{self.route}/v1/orgs/{scope.org_id}/events/{scope.edition_id}/offline/{device}/{command}",
            authorization="Bearer "+token.reveal_text(),payload=body,timeout=3).value
        if type(value) is not dict:raise DomainError("OFFLINE_RESPONSE_INVALID")
        return value


class StaffOffline:
    def __init__(self,authority,reg_trust,reg_introspector,client,public_key):
        if authority.store.config.profile!="test" or type(client) is not RegOfflineClient or type(public_key) is not bytes or len(public_key)!=32 or reg_trust.realm!="staff" or reg_trust.issuer!=authority.trust.issuer or reg_trust.audience==authority.trust.audience:
            raise DomainError("TEST_OFFLINE_PROOF_REQUIRED")
        self.authority,self.client,self.key=authority,client,public_key
        self.validator=IdentityValidator(reg_trust,reg_introspector,authority.directory,clock=authority.clock)
        self.policy=ProviderPolicy("LFC-Reg-System",reg_trust.audience,{"staff":reg_trust.issuer})

    def require(self,staff,reg,scope,resource):
        if type(staff) is not SecretValue or type(reg) is not SecretValue:raise DomainError("OFFLINE_PROOFS_REQUIRED")
        p=self.authority.authenticate(staff.reveal_text())
        try:q=self.validator.authenticate(reg.reveal_text())
        except IdentityError as exc:raise DomainError("OFFLINE_PROOF_DENIED") from exc
        if (p.actor_id,p.issuer,p.subject)!=(q.actor_id,q.issuer,q.subject):raise DomainError("OFFLINE_PROOF_DENIED")
        d=self.policy.evaluate(ACTION,RequestScope(scope.org_id,scope.edition_id),
            Resource("LFC-Reg-System","badge",scope.org_id,scope.edition_id,resource),q,
            self.authority.directory.grants(q,scope),now=self.authority.now())
        if not d.allowed:raise DomainError("OFFLINE_PERMISSION_DENIED")
        return p

    def enroll(self,staff,reg,scope,device):
        self.require(staff,reg,scope,scope.edition_id)
        return self.client.call(reg,scope,device,"enroll",{})["state"]

    def lease(self,staff,reg,scope,device,ttl):
        principal=self.require(staff,reg,scope,scope.edition_id)
        result=self.client.call(reg,scope,device,"lease",{"ttl":ttl})
        if set(result)!={"lease","bundle"}:raise DomainError("OFFLINE_RESPONSE_INVALID")
        lease=parse_lease(result["lease"]);signed,_=verify_bundle(result["bundle"],self.key)
        if (lease!=signed or (lease.scope.actor_id,lease.scope.organization_id,lease.scope.event_id,lease.scope.device_id)!=(principal.actor_id,scope.org_id,scope.edition_id,device)
            or not lease.active(self.authority.now())):
            raise DomainError("OFFLINE_SCOPE_MISMATCH")
        return lease,result["bundle"]

    def revoke(self,staff,reg,scope,device):
        self.require(staff,reg,scope,scope.edition_id)
        return self.client.call(reg,scope,device,"revoke",{})["state"]

    def sync(self,staff,reg,scope,device):
        return RemoteSync(self,staff,reg,scope,device)


class RemoteSync:
    def __init__(self,owner,staff,reg,scope,device):
        self.owner,self.staff,self.reg,self.scope,self.device=owner,staff,reg,scope,device

    def apply(self,lease,operation,*,now):
        try:
            p=self.owner.require(self.staff,self.reg,self.scope,operation.resource_id)
            if (lease.scope.actor_id,lease.scope.organization_id,lease.scope.event_id,lease.scope.device_id)!=(p.actor_id,self.scope.org_id,self.scope.edition_id,self.device):
                raise DomainError("OFFLINE_SCOPE_MISMATCH")
            result=self.owner.client.call(self.reg,self.scope,self.device,"sync",{"lease":lease.wire(),"operation":operation.wire()})
            outcome=SyncOutcome(**result)
            if outcome.operation_id!=operation.id:raise DomainError("OFFLINE_RESPONSE_MISMATCH")
            return outcome
        except (CommunicationError,DomainError,ValueError,TypeError,OfflineError) as exc:
            # No local confirmed admission or invented terminal rejection on unavailable authority.
            raise SyncUnavailable() from exc
