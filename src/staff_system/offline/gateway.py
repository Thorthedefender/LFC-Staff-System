"""Test-only native offline gateway: owning Staff/Reg proofs and verified dataset."""
from pathlib import Path
from time import time
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from lfc_foundation.security import SecretValue
from lfc_foundation.offline import QueueOperation,SyncUnavailable,OfflineError
from ..domain import EventScope,DomainError,verify_schema
from ..identity import StaffAuthority
from ..identity.native_staff import STAFF_ANDROID,REG_ANDROID,ANDROID_ROUTE,LEGACY_ROUTE,ScopedAudienceProof
from .client import StaffOffline,RegOfflineClient
from .protocol import parse_lease,verify_bundle

FIELDS={"enroll":(),"lease":("ttl",),"sync":("lease","operation"),"revoke":()}

class OfflineGateway:
    def __init__(self,root,staff_trust,staff_introspector,reg_trust,reg_introspector,client,public_key,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute() or type(client) is not RegOfflineClient:
            raise DomainError("TEST_OFFLINE_GATEWAY_REQUIRED")
        self.route=ANDROID_ROUTE if staff_trust.audience==STAFF_ANDROID else LEGACY_ROUTE
        native=self.route==ANDROID_ROUTE
        if client.native!=native or (reg_trust.audience==REG_ANDROID)!=native:raise DomainError("OFFLINE_CLIENT_LANE_DENIED")
        self.root,self.st,self.si,self.rt,self.ri,self.client,self.key,self.clock=root,staff_trust,ScopedAudienceProof(staff_trust,staff_introspector,STAFF_ANDROID),reg_trust,ScopedAudienceProof(reg_trust,reg_introspector,REG_ANDROID),client,public_key,clock
    def invoke(self,staff,reg,org,event,device,command,body):
        if not staff or not reg:return 403,{"code":"PROOFS_REQUIRED"}
        if command not in FIELDS or type(body) is not dict or set(body)!=set(FIELDS[command]):return 400,{"code":"INVALID_REQUEST"}
        if not (self.root/"staff.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
        try:
            scope=EventScope(org,event);st,rt=SecretValue(staff.encode()),SecretValue(reg.encode())
            with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
                if not verify_schema(store):return 503,{"code":"UNAVAILABLE"}
                owner=StaffOffline(StaffAuthority(store,self.st,self.si,clock=self.clock),self.rt,self.ri,self.client,self.key)
                if command=="enroll":return 200,{"state":owner.enroll(st,rt,scope,device)}
                if command=="revoke":return 200,{"state":owner.revoke(st,rt,scope,device)}
                if command=="lease":
                    lease,bundle=owner.lease(st,rt,scope,device,body["ttl"])
                    signed,badges=verify_bundle(bundle,self.key)
                    if lease!=signed:raise DomainError("OFFLINE_SCOPE_MISMATCH")
                    return 200,{"lease":lease.wire(),"badges":badges}
                lease=parse_lease(body["lease"]);op=QueueOperation.from_wire(body["operation"])
                if op.status!="pending":return 400,{"code":"INVALID_REQUEST"}
                value=owner.sync(st,rt,scope,device).apply(lease,op,now=int(self.clock()))
                return 200,{"operation_id":value.operation_id,"status":value.status,"code":value.code,"revision":value.revision}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if "DENIED" in str(exc) or "MISMATCH" in str(exc) else (400,{"code":"INVALID_REQUEST"})
        except (OfflineError,ValueError,TypeError,KeyError):return 400,{"code":"INVALID_REQUEST"}
        except (SyncUnavailable,DataError):return 503,{"code":"UNAVAILABLE"}
        except Exception:return 503,{"code":"UNAVAILABLE"}
