"""Staff-owned desk presentation/service client through verified Reg API only."""
from hashlib import sha256
from importlib.resources import files
import json,re
from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
from lfc_foundation.contracts import compile_contract,validate_payload,negotiate
from lfc_foundation.identity import IdentityValidator,IdentityError
from lfc_foundation.permissions import ProviderPolicy,Resource,RequestScope
from lfc_foundation.security import SecretValue,TlsClientPolicy
from lfc_foundation.values import new_id,parse_id,encode_canonical
from ..domain import DomainError
from ..identity.native_staff import ANDROID_ROUTE,LEGACY_ROUTE

OPERATIONS={
    "lookup":("lookupAttendee","reg.attendee.lookup","attendee"),
    "adjust":("adjustRegistration","reg.registration.manage","registration"),
    "cancel-pending":("cancelPending","reg.registration.manage","registration"),
    "checkin":("checkIn","reg.badge.checkin","badge"),
    "reissue":("reissueBadge","reg.badge.reprint","badge"),
    "privacy-queue":("privacyQueue","reg.registration.manage","registration"),
    "privacy-review":("privacyReview","reg.registration.manage","registration"),
    "finance":("financeSummary","reg.finance.read","financial-report"),
    "settlement-status":("settlementStatus","reg.finance.read","financial-report"),
    "reconciliation":("reconciliationSummary","reg.finance.read","financial-report"),
    "refund-request":("requestRefund","reg.refund.request","refund"),
    "refund-approve":("approveRefund","reg.refund.execute","refund"),
    "refund-execute":("executeRefund","reg.refund.execute","refund"),
    "export-request":("requestExport","reg.export.private","export"),
    "export-approve":("approveExport","reg.export.private","export"),
    "export":("exportRoster","reg.export.private","export"),
}
REPLAY_SAFE={"checkin","reissue","refund-request","refund-execute","export-request"}


class RegDeskClient:
    def __init__(self,origin,tls:TlsClientPolicy,*,profile,api_version="1.0.0",native=False):
        if profile!="test" or type(tls) is not TlsClientPolicy:raise DomainError("TEST_DESK_CLIENT_REQUIRED")
        self.client=ApiClient(HttpTransport(origin,tls_policy=tls),retry=RetryPolicy(attempts=2,base_delay=0.01,max_delay=0.02))
        if api_version not in ("1.0.0","1.1.0","1.2.0"):raise DomainError("DESK_VERSION_UNSUPPORTED")
        if type(native) is not bool or (native and (api_version!="1.2.0" or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",origin))):raise DomainError("NATIVE_DESK_CONFIG_DENIED")
        self.api_version=api_version;self.native=native;self.route=ANDROID_ROUTE if native else LEGACY_ROUTE
        package=files("staff_system.integration")
        pinned={"1.0.0":("reg-desk-pin.json","reg-desk-v1.json"),"1.1.0":("reg-finance-pin.json","reg-desk-v1.1.json"),
                "1.2.0":("reg-privacy-pin.json","reg-desk-v1.2.json")}[api_version]
        pin=json.loads(package.joinpath(pinned[0]).read_bytes())
        raw=package.joinpath(pinned[1]).read_bytes()
        if sha256(raw).hexdigest()!=pin["contract_sha256"]:raise DomainError("DESK_CONTRACT_MISMATCH")
        if native:
            manifest=package.joinpath("reg-android-desk-v1.json").read_bytes();native_pin=json.loads(package.joinpath("reg-android-desk-pin.json").read_bytes())
            if sha256(manifest).hexdigest()!=native_pin["contract_sha256"]:raise DomainError("NATIVE_DESK_CONTRACT_MISMATCH")
            self.native_commands=frozenset(json.loads(manifest)["allowed_actions"])
            if self.native_commands!=frozenset(("lookup","checkin","reissue")):raise DomainError("NATIVE_DESK_CONTRACT_MISMATCH")
        self.contract=compile_contract(json.loads(raw))
        if self.contract.provider!="LFC-Reg-System" or not negotiate(self.contract,major=1,tested_versions=[pin["api_version"]],required_capabilities=["reg.desk","reg.badge.checkin"])["compatible"]:
            raise DomainError("DESK_CONTRACT_MISMATCH")

    def validate(self,action,body):
        if self.native and action not in self.native_commands:raise DomainError("NATIVE_DESK_OPERATION_DENIED")
        if action not in OPERATIONS or (self.api_version=="1.0.0" and action in ("settlement-status","reconciliation")) or (self.api_version!="1.2.0" and action in ("privacy-queue","privacy-review")):raise DomainError("DESK_OPERATION_INVALID")
        op=self.contract.operation(OPERATIONS[action][0]);validate_payload(op.request[1],body);return op

    def call(self,scope,action,resource,body,token):
        op=self.validate(action,body)
        idempotent=action in REPLAY_SAFE
        key=body["request_id"] if action=="reissue" else resource if idempotent else None
        result=self.client.request("POST",f"/{self.route}/v1/orgs/{scope.org_id}/events/{scope.edition_id}/{action}/{resource}",payload=body,
            authorization="Bearer "+token.reveal_text(),idempotency_key=key,provider_idempotent=idempotent,timeout=3).value
        validate_payload(op.responses["200"],result)
        return result


class StaffDesk:
    """Enforce Staff's actual assigned role plus independently verified Reg owning permission."""
    def __init__(self,authority,reg_trust,reg_introspector,client:RegDeskClient):
        if authority.store.config.profile!="test" or type(client) is not RegDeskClient or reg_trust.realm!="staff" or reg_trust.issuer!=authority.trust.issuer or reg_trust.audience==authority.trust.audience:
            raise DomainError("TEST_DESK_REQUIRED")
        self.authority,self.store,self.client=authority,authority.store,client
        self.reg_validator=IdentityValidator(reg_trust,reg_introspector,authority.directory,clock=authority.clock)
        self.policy=ProviderPolicy("LFC-Reg-System",reg_trust.audience,{"staff":reg_trust.issuer})

    def _check(self,p,scope,action,resource):
        _,permission,kind=OPERATIONS[action]
        decision=self.policy.evaluate(permission,RequestScope(scope.org_id,scope.edition_id),
            Resource("LFC-Reg-System",kind,scope.org_id,scope.edition_id,resource),p,self.authority.directory.grants(p,scope),now=self.authority.now())
        if not decision.allowed and decision.code!="APPROVAL_REQUIRED":
            raise DomainError("STAFF_DESK_DENIED")
        # Approval-required operations are merely forwarded for Reg's real owning approval decision.

    def _event(self,db,operation_id,state):
        db.execute("INSERT INTO staff_desk_events VALUES(?,?,?,?)",(new_id(),operation_id,state,self.authority.now()))

    def invoke(self,staff_token,reg_token,scope,action,resource,body,operation_id):
        if type(staff_token) is not SecretValue or type(reg_token) is not SecretValue:raise DomainError("DESK_PROOFS_REQUIRED")
        parse_id(resource);parse_id(operation_id);self.client.validate(action,body)
        staff=self.authority.authenticate(staff_token.reveal_text())
        try:reg=self.reg_validator.authenticate(reg_token.reveal_text())
        except IdentityError as exc:raise DomainError("REG_PROOF_DENIED") from exc
        if (staff.actor_id,staff.issuer,staff.subject)!=(reg.actor_id,reg.issuer,reg.subject):raise DomainError("REG_PROOF_DENIED")
        self._check(reg,scope,action,resource)
        fingerprint=sha256(encode_canonical(body)).hexdigest()
        context=(scope.org_id,scope.edition_id,staff.actor_id,action,resource,fingerprint)
        with self.store.transaction() as db:
            self._check(reg,scope,action,resource)
            prior=db.execute("SELECT org_id,edition_id,actor_id,action,resource_id,request_sha256,state FROM staff_desk_receipts WHERE id=?",(operation_id,)).fetchone()
            if prior and tuple(prior[:6])!=context:return {"delivery":"conflict"}
            if prior and action not in REPLAY_SAFE:return {"delivery":prior[6]}
            if not prior:db.execute("INSERT INTO staff_desk_receipts VALUES(?,?,?,?,?,?,?,?,?)",(operation_id,*context,"pending",self.authority.now()))
            else:db.execute("UPDATE staff_desk_receipts SET state='pending',updated_at=? WHERE id=?",(self.authority.now(),operation_id))
            self._event(db,operation_id,"pending")
        # Do not persist response credential, private roster, identity token or data payload; digest only.
        result=None
        try:
            result=self.client.call(scope,action,resource,body,reg_token)
            state="responded"
        except CommunicationError as exc:state="rejected" if exc.status in (400,403,404,409) else "unknown"
        except (DomainError,ValueError):state="unknown"
        with self.store.transaction() as db:
            db.execute("UPDATE staff_desk_receipts SET state=?,updated_at=? WHERE id=?",(state,self.authority.now(),operation_id))
            self._event(db,operation_id,state)
        return {"delivery":state,"result":result} if result is not None else {"delivery":state}
