"""Staff event-policy administration via actual Reg-owned scoped API."""
from hashlib import sha256
from importlib.resources import files
import json

from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
from lfc_foundation.contracts import compile_contract,validate_payload,negotiate
from lfc_foundation.identity import IdentityValidator,IdentityError,TrustPolicy
from lfc_foundation.security import SecretValue,TlsClientPolicy
from lfc_foundation.values import new_id,parse_id,encode_canonical
from ..domain import DomainError

OPS={"pools":"putPool","tiers":"putTier","discounts":"putDiscount"}


class RegPolicyClient:
    def __init__(self,origin,tls:TlsClientPolicy,*,profile):
        if profile!="test" or type(tls) is not TlsClientPolicy:raise DomainError("TEST_POLICY_CLIENT_REQUIRED")
        self.client=ApiClient(HttpTransport(origin,tls_policy=tls),retry=RetryPolicy(attempts=2,base_delay=0.01,max_delay=0.02))
        root=files("staff_system.integration")
        pin=json.loads(root.joinpath("reg-provider-pin.json").read_bytes())
        raw=root.joinpath("reg-policy-v1.json").read_bytes()
        if sha256(raw).hexdigest()!=pin["contract_sha256"]:raise DomainError("POLICY_CONTRACT_MISMATCH")
        self.contract=compile_contract(json.loads(raw))
        if self.contract.provider!="LFC-Reg-System" or not negotiate(self.contract,major=1,tested_versions=[pin["api_version"]],required_capabilities=["reg.catalog.manage"])["compatible"]:
            raise DomainError("POLICY_CONTRACT_MISMATCH")

    def validate(self,kind,body):
        if kind not in OPS:raise DomainError("INVALID_POLICY_OPERATION")
        operation=self.contract.operation(OPS[kind])
        validate_payload(operation.request[1],body)
        return operation

    def put(self,scope,kind,resource,body,token:SecretValue):
        operation=self.validate(kind,body)
        parse_id(resource)
        if type(token) is not SecretValue:raise DomainError("REG_PROOF_REQUIRED")
        result=self.client.request("PUT",f"/internal/v1/orgs/{scope.org_id}/events/{scope.edition_id}/{kind}/{resource}",
            payload=body,authorization="Bearer "+token.reveal_text(),idempotency_key=resource,provider_idempotent=True,timeout=3).value
        validate_payload(operation.responses["200"],result)
        if result!={"status":"created","resource_id":resource}:raise DomainError("REG_RESPONSE_MISMATCH")
        return result


class RegistrationPolicy:
    """Persist only local receipt/evidence, never independent catalog records."""
    def __init__(self,authority,reg_trust:TrustPolicy,reg_introspector,client:RegPolicyClient):
        if (authority.store.config.profile!="test" or type(client) is not RegPolicyClient or
                reg_trust.realm!="staff" or reg_trust.issuer!=authority.trust.issuer or reg_trust.audience==authority.trust.audience):
            raise DomainError("TEST_POLICY_SCOPE_REQUIRED")
        self.authority,self.store,self.client=authority,authority.store,client
        self.reg_validator=IdentityValidator(reg_trust,reg_introspector,authority.directory,clock=authority.clock)

    def _event(self,db,resource,state):
        db.execute("INSERT INTO staff_reg_policy_events VALUES(?,?,?,?)",(new_id(),resource,state,self.authority.now()))

    def submit(self,staff_token:SecretValue,reg_token:SecretValue,scope,kind,resource,body):
        if type(staff_token) is not SecretValue or type(reg_token) is not SecretValue:
            raise DomainError("POLICY_PROOFS_REQUIRED")
        self.client.validate(kind,body);parse_id(resource)
        principal=self.authority.authenticate(staff_token.reveal_text())
        self.authority.require(principal,scope,"staff.event.publish",scope.edition_id,"event")
        try:reg_principal=self.reg_validator.authenticate(reg_token.reveal_text())
        except IdentityError as exc:raise DomainError("REG_PROOF_DENIED") from exc
        if (principal.actor_id,principal.issuer,principal.subject)!=(reg_principal.actor_id,reg_principal.issuer,reg_principal.subject) or "reg.catalog.manage" not in reg_principal.scopes:
            raise DomainError("REG_PROOF_DENIED")
        fingerprint=sha256(encode_canonical(body)).hexdigest()
        context=(scope.org_id,scope.edition_id,principal.actor_id,kind,fingerprint)
        with self.store.transaction() as db:
            self.authority.require(principal,scope,"staff.event.publish",scope.edition_id,"event")
            event=db.execute("SELECT state FROM editions WHERE id=? AND org_id=?",(scope.edition_id,scope.org_id)).fetchone()
            if not event or event[0]!="published":return {"status":"event-unavailable"}
            old=db.execute("SELECT org_id,edition_id,actor_id,kind,request_sha256,state FROM staff_reg_policy_receipts WHERE resource_id=?",(resource,)).fetchone()
            if old and tuple(old[:5])!=context:return {"status":"conflict"}
            if old and old[5]=="confirmed":return {"status":"confirmed","resource_id":resource}
            if not old:
                db.execute("INSERT INTO staff_reg_policy_receipts VALUES(?,?,?,?,?,?,?,?)",(resource,*context,"pending",self.authority.now()))
            else:db.execute("UPDATE staff_reg_policy_receipts SET state='pending',updated_at=? WHERE resource_id=?",(self.authority.now(),resource))
            self._event(db,resource,"pending")
        # Do not perform network I/O inside owning database transaction.
        try:
            self.client.put(scope,kind,resource,body,reg_token)
            state="confirmed"
        except CommunicationError as exc:
            state="rejected" if exc.status in (400,403,409) else "unknown"
        except (DomainError,ValueError):
            state="unknown"
        with self.store.transaction() as db:
            current=db.execute("SELECT state FROM staff_reg_policy_receipts WHERE resource_id=?",(resource,)).fetchone()
            if current is None:raise DomainError("POLICY_RECEIPT_MISSING")
            if current[0]=="confirmed":return {"status":"confirmed","resource_id":resource}
            db.execute("UPDATE staff_reg_policy_receipts SET state=?,updated_at=? WHERE resource_id=?",(state,self.authority.now(),resource))
            self._event(db,resource,state)
        return {"status":state,"resource_id":resource}
